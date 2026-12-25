//! Offline envelope validation, execution lease queue, and receipt state
//! machine for the standalone ProofMesh Verifier (`#1`/`#3`).
//!
//! Offline mode never issues a passing verdict; trusted verdicts require an
//! explicit process-local [`queue::TrustPolicy`] that is never persisted.

pub mod fs_util;
pub mod lean;
pub mod protocol;
pub mod queue;
pub mod runner;

use crate::protocol::{Request, MAX_PREVIEW_BYTES};
use serde_json::{json, Value};

/// Validate a versioned verification request offline without issuing a verdict.
pub fn preview(bytes: &[u8]) -> Option<Value> {
    if bytes.len() > MAX_PREVIEW_BYTES {
        return None;
    }
    let req: Request = serde_json::from_slice(bytes).ok()?;
    req.validate().ok()?;
    Some(json!({
        "request": req,
        "mode": "offline",
        "execution": "not_run",
        "verdict": null
    }))
}
