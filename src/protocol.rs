//! Versioned offline request, execution lease, and receipt protocol (`#1`/`#3`).
//!
//! Execution leases are strictly separate from PM user work leases. Lease IDs
//! use an opaque, fixed-width hexadecimal counter (`lease-<16 hex>`) so they
//! can never exceed identifier length limits or collide on `:` separators.

mod identifiers;
mod mathlib;
mod receipt;
#[cfg(test)]
mod tests;
mod validation;

pub use identifiers::{
    format_lease_id, is_valid_identifier, is_valid_lease_id, is_valid_protocol_identifier,
    is_valid_sha256_hex, parse_lease_id_seq,
};
pub use mathlib::{closure_needs_mathlib, needs_mathlib, needs_mathlib_in_source};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Consumable CPU and memory reported alongside the worker's slot limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerTres {
    pub cpu_millis_total: u64,
    pub cpu_millis_available: u64,
    pub mem_mib_total: u64,
    pub mem_mib_available: u64,
}

impl WorkerTres {
    pub fn is_valid(self) -> bool {
        self.cpu_millis_total > 0
            && self.mem_mib_total > 0
            && self.cpu_millis_available <= self.cpu_millis_total
            && self.mem_mib_available <= self.mem_mib_total
    }
}

pub const SCHEMA_VERSION: u8 = 1;
/// Server Unix time in milliseconds when returning a lease or renewal.
pub const SERVER_TIME_MS_HEADER: &str = "x-pm-server-time-ms";
/// Optional completion headers keep v1 receipt JSON readable by strict older servers.
pub const ELAPSED_MS_HEADER: &str = "x-pm-elapsed-ms";
pub const COMPILE_MS_HEADER: &str = "x-pm-compile-ms";
pub const MEMORY_LIMIT_MB_HEADER: &str = "x-pm-memory-limit-mb";
pub const PEAK_RSS_KB_HEADER: &str = "x-pm-peak-rss-kb";
pub const MAX_IDENTIFIER_LEN: usize = 128;
pub const MAX_PREVIEW_BYTES: usize = 16_384;
pub const MAX_DETAIL_LEN: usize = 4_096;
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
pub const MAX_ATTEMPTS_LIMIT: u32 = 32;
pub const MAX_QUEUE_JOBS: usize = 4_096;
pub const MAX_QUEUE_RECEIPTS: usize = 4_096;
pub const MAX_QUEUE_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const LEASE_ID_PREFIX: &str = "lease-";
pub const LEASE_ID_LEN: usize = 22;

/// Canonical capability matrix aligned with `ProofMesh-Bench-Lean4` and
/// `ProofMesh-Bench-LAMPAS`.
pub const PARITY_CAPABILITIES: [&str; 8] = [
    "lean4:l1",
    "lean4:l1-glue",
    "lean4:l1-draft",
    "lean4:axioms",
    "lean4:module-build",
    "lean4:l2",
    "lean4:certificate",
    "lab725:holdout-check",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError {
    pub message: String,
}

impl ProtocolError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProtocolError {}

/// Versioned verification request binding project, workbench, work item,
/// delivery, capability, environment, and content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema_version: u8,
    pub request_id: String,
    pub project_id: String,
    pub bench_id: String,
    pub manifest_version: String,
    pub work_id: String,
    pub work_version: u64,
    pub delivery_id: String,
    pub capability: String,
    pub environment_id: String,
    pub content_sha256: String,
}

/// Execution lease held by a verification worker, independent of PM work leases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionLease {
    pub lease_id: String,
    pub request_id: String,
    pub worker_id: String,
    pub epoch: u64,
    pub attempt: u32,
    pub acquired_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    NotRun,
    Passed,
    Failed,
    InfraFault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    ProofRejected,
    ResourceLimit,
    Timeout,
    Environment,
    InvalidInput,
}

/// Verification receipt bound to all request fields plus execution lease metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub schema_version: u8,
    pub request_id: String,
    pub project_id: String,
    pub bench_id: String,
    pub manifest_version: String,
    pub work_id: String,
    pub work_version: u64,
    pub delivery_id: String,
    pub capability: String,
    pub environment_id: String,
    pub content_sha256: String,
    pub lease_id: String,
    pub worker_id: String,
    pub epoch: u64,
    pub attempt: u32,
    pub outcome: Outcome,
    #[serde(default)]
    pub failure_class: Option<FailureClass>,
    pub trusted: bool,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_rss_kb: Option<u64>,
}
