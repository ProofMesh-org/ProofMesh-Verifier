//! Strict lexeme-preserving JSON canonicalizer and `runner-v1` schema validation.
//!
//! Shared by `pm-verifier-server` (`RunnerPayload::validate`) and `pm-worker`
//! (`validate_runner_plan`, `plan_need`, `execute_runner`, `parse_runner_v1_result`).
//! Zero external dependencies beyond `std`.

mod job;
mod json;
mod result;
#[cfg(test)]
mod tests;

pub use job::validate_runner_job_json;
pub use json::{parse_strict_json, write_canonical_json};
pub use result::{canonical_result_core_bytes, validate_runner_result_json};

use crate::protocol::{is_valid_protocol_identifier, FailureClass, Outcome};
use std::collections::BTreeMap;

pub const MAX_RUNNER_JOB_BYTES: usize = 1_048_576;
pub const MAX_JSON_DEPTH: usize = 128;
pub const MAX_DIAGNOSTICS_LEN: usize = 16_384;
pub const MAX_ARTIFACTS: usize = 128;
pub const MAX_ARTIFACT_BYTES: u64 = 1_073_741_824;
pub const MIN_MEMORY_MB: u64 = 16;
pub const MAX_MEMORY_MB: u64 = 1_048_576;
pub(crate) const MAX_CPUS: u64 = 1024;
pub const MAX_TIMEOUT_SECS: u64 = 86_400;
pub const MIN_OUTPUT_BYTES: u64 = 1_024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    /// Exact raw JSON numeric lexeme (e.g. `"1e-05"`, `"1e+20"`, `"1.0"`, `"42"`),
    /// verified valid RFC 8259 syntax and finite IEEE-754 f64.
    Number(String),
    Str(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_object(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_exact_u64(&self) -> Option<u64> {
        match self {
            Self::Number(raw) => {
                if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                raw.parse::<u64>().ok()
            }
            _ => None,
        }
    }

    fn as_finite_f64(&self) -> Option<f64> {
        match self {
            Self::Number(raw) => raw.parse::<f64>().ok().filter(|f| f.is_finite()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedRunnerJob {
    pub job_id: String,
    pub runner_kind: String,
    pub timeout_secs: u64,
    pub max_memory_mb: u64,
    pub max_cpus: f64,
    pub max_output_bytes: u64,
    pub network: String,
    pub project_id: Option<String>,
    pub work_id: Option<String>,
    pub work_version: Option<u64>,
    pub bench_id: Option<String>,
    pub manifest_version: Option<String>,
    pub request_id: Option<String>,
    pub capability: Option<String>,
    pub environment_id: Option<String>,
    pub source_delivery_id: Option<String>,
    pub source_version: Option<u64>,
    pub input_content_sha256: Option<String>,
}

impl ParsedRunnerJob {
    /// Round up fractional CPUs identically at dispatch and local admission.
    pub fn cpu_millis(&self) -> u64 {
        (self.max_cpus * 1000.0).ceil() as u64
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRunnerResult {
    pub job_id: String,
    pub runner_kind: String,
    pub ok: bool,
    pub verdict: Outcome,
    pub failure_class: Option<FailureClass>,
    pub trusted_execution: bool,
    pub config_sha256: String,
    pub result_sha256: String,
    pub diagnostics: String,
    pub request_id: Option<String>,
}

pub fn is_valid_runner_kind(value: &str) -> bool {
    let b = value.as_bytes();
    (2..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

pub fn is_valid_artifact_name(value: &str) -> bool {
    if value.is_empty() || value.len() > 255 {
        return false;
    }
    value.split('/').all(|seg| {
        !seg.is_empty()
            && seg.as_bytes()[0].is_ascii_alphanumeric()
            && !seg.ends_with('.')
            && !seg.contains("..")
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    })
}

pub fn is_valid_media_type(value: &str) -> bool {
    if !(3..=127).contains(&value.len()) {
        return false;
    }
    let Some((ty, sub)) = value.split_once('/') else {
        return false;
    };
    if sub.contains('/') {
        return false;
    }
    let valid_part = |part: &str| {
        let b = part.as_bytes();
        (1..=63).contains(&b.len())
            && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
            && b.iter()
                .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"!#$&^_.+-".contains(&c))
    };
    valid_part(ty) && valid_part(sub)
}

const JOB_PROVENANCE_STR_KEYS: [&str; 8] = [
    "project_id",
    "work_id",
    "bench_id",
    "manifest_version",
    "request_id",
    "capability",
    "environment_id",
    "source_delivery_id",
];

const JOB_PROVENANCE_INT_KEYS: [&str; 2] = ["work_version", "source_version"];

fn read_optional_id(
    map: &BTreeMap<String, JsonVal>,
    key: &str,
) -> Result<Option<String>, &'static str> {
    match map.get(key) {
        None => Ok(None),
        Some(v) => {
            let s = v.as_str().ok_or("provenance field must be string")?;
            if !is_valid_protocol_identifier(s) {
                return Err("invalid provenance identifier");
            }
            Ok(Some(s.to_owned()))
        }
    }
}

fn read_optional_pos_u64(
    map: &BTreeMap<String, JsonVal>,
    key: &str,
) -> Result<Option<u64>, &'static str> {
    match map.get(key) {
        None => Ok(None),
        Some(v) => {
            let n = v
                .as_exact_u64()
                .filter(|&n| n >= 1)
                .ok_or("provenance integer must be >= 1")?;
            Ok(Some(n))
        }
    }
}
