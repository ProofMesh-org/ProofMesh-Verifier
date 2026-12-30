//! Versioned offline request, execution lease, and receipt protocol (`#1`/`#3`).
//!
//! Execution leases are strictly separate from PM user work leases. Lease IDs
//! use an opaque, fixed-width hexadecimal counter (`lease-<16 hex>`) so they
//! can never exceed identifier length limits or collide on `:` separators.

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

/// Admission depends on permitted imports even when the submitted text does
/// not currently use them. Callers with missing metadata must assume Mathlib.
pub fn needs_mathlib<'a>(imports: impl IntoIterator<Item = &'a String>) -> bool {
    imports
        .into_iter()
        .any(|name| name == "Mathlib" || name.starts_with("Mathlib."))
}

/// Conservative Mathlib detection over both declared imports and comment-masked
/// Lean source. Callers with missing metadata or unbalanced comments assume Mathlib.
pub fn needs_mathlib_in_source<'a>(
    source: &str,
    imports: impl IntoIterator<Item = &'a String>,
    metadata_known: bool,
) -> bool {
    if !metadata_known {
        return true;
    }
    if needs_mathlib(imports) {
        return true;
    }
    let Some(visible) = crate::lean::mask_comments(source) else {
        // An invalid source must never be admitted with an understated heap.
        return true;
    };
    visible.lines().any(|line| {
        let line = line.trim_start();
        line.strip_prefix("import")
            .and_then(|rest| rest.strip_prefix([' ', '\t']))
            .is_some_and(|rest| {
                rest.split_whitespace()
                    .any(|name| name == "Mathlib" || name.starts_with("Mathlib."))
            })
    })
}

/// Conservatively inspect module and consumer Lean source inside closure JSON.
pub fn closure_needs_mathlib(source: &str) -> bool {
    fn has_mathlib(src: &str) -> bool {
        needs_mathlib_in_source(src, std::iter::empty(), true)
    }
    serde_json::from_str::<serde_json::Value>(source).is_ok_and(|value| {
        let Some(doc) = value.as_object() else {
            return false;
        };
        doc.get("policy").and_then(serde_json::Value::as_str) == Some("closure-v1")
            && (doc
                .get("modules")
                .and_then(serde_json::Value::as_array)
                .is_none_or(|modules| {
                    modules.iter().any(|module| {
                        module
                            .get("source")
                            .and_then(serde_json::Value::as_str)
                            .is_none_or(has_mathlib)
                    })
                })
                || doc
                    .get("consumer")
                    .and_then(serde_json::Value::as_str)
                    .is_none_or(has_mathlib))
    })
}

pub const SCHEMA_VERSION: u8 = 1;
/// Server Unix time in milliseconds when returning a lease or renewal.
pub const SERVER_TIME_MS_HEADER: &str = "x-pm-server-time-ms";
/// Optional completion headers keep v1 receipt JSON readable by strict older servers.
pub const ELAPSED_MS_HEADER: &str = "x-pm-elapsed-ms";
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
/// `ProofMesh-Bench-725`.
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

/// Canonical protocol identifier: `1..=128` ASCII bytes, starting with
/// `[A-Za-z0-9]`, containing only `[A-Za-z0-9_.:-]`, and forbidding `".."`.
pub fn is_valid_protocol_identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=MAX_IDENTIFIER_LEN).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && !value.contains("..")
        && bytes
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"-_:.".contains(c))
}

/// Validate protocol identifier strings (`1..=128` ASCII bytes).
pub fn is_valid_identifier(value: &str) -> bool {
    is_valid_protocol_identifier(value)
}

/// Validate a 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// Format an opaque, bounded lease identifier (`lease-<16 lowercase hex>`).
pub fn format_lease_id(seq: u64) -> String {
    format!("{LEASE_ID_PREFIX}{seq:016x}")
}

/// Parse and validate an opaque lease identifier, returning its sequence number.
pub fn parse_lease_id_seq(value: &str) -> Option<u64> {
    if value.len() != LEASE_ID_LEN {
        return None;
    }
    let hex = value.strip_prefix(LEASE_ID_PREFIX)?;
    if !hex
        .bytes()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return None;
    }
    let seq = u64::from_str_radix(hex, 16).ok()?;
    (seq >= 1).then_some(seq)
}

pub fn is_valid_lease_id(value: &str) -> bool {
    parse_lease_id_seq(value).is_some()
}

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

impl Request {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ProtocolError::new(format!(
                "unsupported schema_version {}",
                self.schema_version
            )));
        }
        if self.work_version == 0 {
            return Err(ProtocolError::new("work_version must be >= 1"));
        }
        for (name, value) in [
            ("request_id", self.request_id.as_str()),
            ("project_id", self.project_id.as_str()),
            ("bench_id", self.bench_id.as_str()),
            ("manifest_version", self.manifest_version.as_str()),
            ("work_id", self.work_id.as_str()),
            ("delivery_id", self.delivery_id.as_str()),
            ("capability", self.capability.as_str()),
            ("environment_id", self.environment_id.as_str()),
        ] {
            if !is_valid_identifier(value) {
                return Err(ProtocolError::new(format!("invalid {name}")));
            }
        }
        if !is_valid_sha256_hex(&self.content_sha256) {
            return Err(ProtocolError::new(
                "content_sha256 must be 64 lowercase hex characters",
            ));
        }
        Ok(())
    }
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

impl ExecutionLease {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if !is_valid_lease_id(&self.lease_id) {
            return Err(ProtocolError::new("invalid opaque lease_id"));
        }
        if !is_valid_identifier(&self.request_id) {
            return Err(ProtocolError::new("invalid lease request_id"));
        }
        if !is_valid_identifier(&self.worker_id) {
            return Err(ProtocolError::new("invalid lease worker_id"));
        }
        if self.epoch == 0 {
            return Err(ProtocolError::new("lease epoch must be >= 1"));
        }
        if self.attempt == 0 {
            return Err(ProtocolError::new("lease attempt must be >= 1"));
        }
        if self.expires_at <= self.acquired_at {
            return Err(ProtocolError::new(
                "lease expires_at must be strictly greater than acquired_at",
            ));
        }
        Ok(())
    }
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

impl Receipt {
    /// Construct a receipt bound to a `Request` and its active `ExecutionLease`.
    pub fn from_request_and_lease(
        req: &Request,
        lease: &ExecutionLease,
        outcome: Outcome,
        failure_class: Option<FailureClass>,
        trusted: bool,
        detail: Option<String>,
    ) -> Self {
        Self {
            schema_version: req.schema_version,
            request_id: req.request_id.clone(),
            project_id: req.project_id.clone(),
            bench_id: req.bench_id.clone(),
            manifest_version: req.manifest_version.clone(),
            work_id: req.work_id.clone(),
            work_version: req.work_version,
            delivery_id: req.delivery_id.clone(),
            capability: req.capability.clone(),
            environment_id: req.environment_id.clone(),
            content_sha256: req.content_sha256.clone(),
            lease_id: lease.lease_id.clone(),
            worker_id: lease.worker_id.clone(),
            epoch: lease.epoch,
            attempt: lease.attempt,
            outcome,
            failure_class,
            trusted,
            detail,
            elapsed_ms: None,
            peak_rss_kb: None,
        }
    }

    pub fn with_metrics(mut self, elapsed_ms: Option<u64>, peak_rss_kb: Option<u64>) -> Self {
        self.elapsed_ms = elapsed_ms;
        self.peak_rss_kb = peak_rss_kb;
        self
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ProtocolError::new(format!(
                "unsupported receipt schema_version {}",
                self.schema_version
            )));
        }
        if self.work_version == 0 || self.epoch == 0 || self.attempt == 0 {
            return Err(ProtocolError::new(
                "work_version, epoch, and attempt must be >= 1",
            ));
        }
        for (name, value) in [
            ("request_id", self.request_id.as_str()),
            ("project_id", self.project_id.as_str()),
            ("bench_id", self.bench_id.as_str()),
            ("manifest_version", self.manifest_version.as_str()),
            ("work_id", self.work_id.as_str()),
            ("delivery_id", self.delivery_id.as_str()),
            ("capability", self.capability.as_str()),
            ("environment_id", self.environment_id.as_str()),
            ("worker_id", self.worker_id.as_str()),
        ] {
            if !is_valid_identifier(value) {
                return Err(ProtocolError::new(format!("invalid receipt {name}")));
            }
        }
        if !is_valid_sha256_hex(&self.content_sha256) {
            return Err(ProtocolError::new(
                "receipt content_sha256 must be 64 lowercase hex characters",
            ));
        }
        if !is_valid_lease_id(&self.lease_id) {
            return Err(ProtocolError::new("invalid receipt opaque lease_id"));
        }
        if let Some(detail) = &self.detail {
            if detail.len() > MAX_DETAIL_LEN {
                return Err(ProtocolError::new(format!(
                    "receipt detail exceeds {MAX_DETAIL_LEN} bytes"
                )));
            }
        }
        match self.outcome {
            Outcome::NotRun => {
                if self.failure_class.is_some() {
                    return Err(ProtocolError::new(
                        "not_run receipt must not carry failure_class",
                    ));
                }
                if self.trusted {
                    return Err(ProtocolError::new(
                        "not_run receipt cannot set trusted=true",
                    ));
                }
            }
            Outcome::Passed => {
                if self.failure_class.is_some() {
                    return Err(ProtocolError::new(
                        "passed receipt must not carry failure_class",
                    ));
                }
                if !self.trusted {
                    return Err(ProtocolError::new(
                        "passed receipt must come from a trusted executor",
                    ));
                }
            }
            Outcome::Failed => {
                if self.failure_class != Some(FailureClass::ProofRejected) {
                    return Err(ProtocolError::new(
                        "failed receipt requires failure_class=proof_rejected",
                    ));
                }
                if !self.trusted {
                    return Err(ProtocolError::new(
                        "failed verdict receipt must come from a trusted executor",
                    ));
                }
            }
            Outcome::InfraFault => {
                if !matches!(
                    self.failure_class,
                    Some(
                        FailureClass::ResourceLimit
                            | FailureClass::Timeout
                            | FailureClass::Environment
                            | FailureClass::InvalidInput
                    )
                ) {
                    return Err(ProtocolError::new(
                        "infra_fault receipt requires resource_limit, timeout, environment, or invalid_input",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn matches_request(&self, req: &Request) -> bool {
        self.schema_version == req.schema_version
            && self.request_id == req.request_id
            && self.project_id == req.project_id
            && self.bench_id == req.bench_id
            && self.manifest_version == req.manifest_version
            && self.work_id == req.work_id
            && self.work_version == req.work_version
            && self.delivery_id == req.delivery_id
            && self.capability == req.capability
            && self.environment_id == req.environment_id
            && self.content_sha256 == req.content_sha256
    }
}

#[cfg(test)]
mod tests {
    use super::{
        format_lease_id, is_valid_identifier, is_valid_protocol_identifier,
        needs_mathlib_in_source, ExecutionLease, FailureClass, Outcome, Receipt, Request,
        MAX_IDENTIFIER_LEN, PARITY_CAPABILITIES, SCHEMA_VERSION,
    };

    #[test]
    fn canonical_protocol_identifier_matches_shared_test_vector() {
        for ok in [
            "alpha",
            "lab725:holdout-check",
            "lean4:l1-glue",
            "v0.1.0",
            "proj:2026",
            "0",
            &"a".repeat(MAX_IDENTIFIER_LEN),
        ] {
            assert!(is_valid_protocol_identifier(ok), "expected valid: {ok:?}");
            assert!(is_valid_identifier(ok), "expected valid: {ok:?}");
        }
        let too_long = "a".repeat(MAX_IDENTIFIER_LEN + 1);
        for bad in [
            "",
            ".",
            "..",
            "a..b",
            ".dot",
            "-dash",
            "_under",
            ":colon",
            "abc\n",
            "a/b",
            "a b",
            too_long.as_str(),
        ] {
            assert!(
                !is_valid_protocol_identifier(bad),
                "expected invalid: {bad:?}"
            );
            assert!(!is_valid_identifier(bad), "expected invalid: {bad:?}");
        }
        assert_eq!(PARITY_CAPABILITIES.len(), 8);
        assert!(PARITY_CAPABILITIES.contains(&"lean4:l1-draft"));
    }

    #[test]
    fn receipt_accepts_invalid_input_under_infra_fault_and_rejects_elsewhere() {
        let req = Request {
            schema_version: SCHEMA_VERSION,
            request_id: "req-1".into(),
            project_id: "proj-1".into(),
            bench_id: "parity-725".into(),
            manifest_version: "0.1.0".into(),
            work_id: "work-1".into(),
            work_version: 1,
            delivery_id: "del-1".into(),
            capability: "lab725:holdout-check".into(),
            environment_id: "runner-v1".into(),
            content_sha256: "a".repeat(64),
        };
        let lease = ExecutionLease {
            lease_id: format_lease_id(1),
            request_id: "req-1".into(),
            worker_id: "worker-1".into(),
            epoch: 1,
            attempt: 1,
            acquired_at: 10,
            expires_at: 60,
        };
        let valid = Receipt::from_request_and_lease(
            &req,
            &lease,
            Outcome::InfraFault,
            Some(FailureClass::InvalidInput),
            false,
            Some("bad params".into()),
        );
        assert!(valid.validate().is_ok());
        assert_eq!(
            serde_json::to_string(&FailureClass::InvalidInput).unwrap(),
            "\"invalid_input\""
        );

        let bad_failed = Receipt::from_request_and_lease(
            &req,
            &lease,
            Outcome::Failed,
            Some(FailureClass::InvalidInput),
            true,
            None,
        );
        assert!(bad_failed.validate().is_err());

        let bad_passed = Receipt::from_request_and_lease(
            &req,
            &lease,
            Outcome::Passed,
            Some(FailureClass::InvalidInput),
            true,
            None,
        );
        assert!(bad_passed.validate().is_err());
    }

    #[test]
    fn needs_mathlib_in_source_uses_canonical_comment_masker() {
        let empty: [&String; 0] = [];
        assert!(needs_mathlib_in_source(
            "theorem x : True := trivial",
            empty,
            false
        ));
        assert!(needs_mathlib_in_source(
            "/-/- -/\nimport Mathlib\n-- -/\ntheorem x : True := trivial",
            empty,
            true
        ));
        assert!(!needs_mathlib_in_source(
            "/- import Mathlib -/\nimport Init\ntheorem x : True := trivial",
            empty,
            true
        ));
        assert!(needs_mathlib_in_source(
            "/- unbalanced import Init",
            empty,
            true
        ));
        let mathlib = "Mathlib.Data.Nat.Basic".to_owned();
        assert!(needs_mathlib_in_source(
            "theorem x : True := trivial",
            [&mathlib],
            true
        ));
    }
}
