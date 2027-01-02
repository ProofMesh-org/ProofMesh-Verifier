//! Hardened sidecar storage for data-only Lean payloads (`POST /v1/enqueue-lean`,
//! `POST /v1/payload`). Only source, frozen declarations, and import allowlists
//! cross the network; executable and workspace paths stay pinned on the worker.

mod storage;
#[cfg(all(test, unix))]
mod tests;
mod validation;

use pm_verifier_contract::protocol::Request;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, path::PathBuf};

pub const MAX_LEAN_PAYLOAD_BYTES: usize = 2_621_440;
pub const MAX_RUNNER_PAYLOAD_BYTES: usize = 1_048_576;

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeanPayload {
    pub request: Request,
    pub source: String,
    pub signatures: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_imports: Option<BTreeSet<String>>,
    /// Exact modules the trusted L1 executor must have installed.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_modules: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_module: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_sorry: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitter_member_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::scheduler::deserialize_vector",
        skip_serializing_if = "Option::is_none"
    )]
    pub resource_hint: Option<crate::scheduler::JobTresDemand>,
}

impl LeanPayload {
    /// Approximate string-length footprint of the dominant payload fields for
    /// bounding in-memory draft queues (not an exact RSS measurement).
    pub fn approx_bytes(&self) -> usize {
        self.source.len()
            + self.signatures.iter().map(String::len).sum::<usize>()
            + self
                .allowed_imports
                .as_ref()
                .map_or(0, |s| s.iter().map(String::len).sum())
            + self.required_modules.iter().map(String::len).sum::<usize>()
            + self.target_module.as_ref().map_or(0, String::len)
            + self.submitter_member_id.as_ref().map_or(0, String::len)
            + self.request.request_id.len()
    }

    /// Strips host-only scheduling metadata before
    /// sending the data-only payload across the worker boundary.
    pub fn for_worker(&self) -> Self {
        let mut out = self.clone();
        out.submitter_member_id = None;
        out.resource_hint = None;
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerPayload {
    pub request: Request,
    pub job_json: String,
}

pub struct RunnerPayloadStore {
    dir: PathBuf,
}

pub struct PayloadStore {
    dir: PathBuf,
}
