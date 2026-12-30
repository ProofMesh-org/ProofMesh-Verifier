use super::{hash, Inventory, Result};
use crate::{guard, probe, verification::Verifier};
use pm_verifier_domain::ExecutionClass::EnvFault;
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub(super) fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub(super) fn module(s: &str) -> bool {
    s.is_ascii() && s.len() <= 1024 && probe::valid_declaration(s)
}

/// Validate the Python registry identity. The cache key additionally binds the
/// full version for historical references that contain only the source digest.
pub(super) struct Entry<'a> {
    pub(super) name: &'a str,
    pub(super) source: &'a str,
    pub(super) version: String,
    pub(super) deps: Vec<&'a str>,
}

pub(super) fn parse<'a>(
    reference: &'a str,
    doc: &'a Value,
    v: &Verifier<'_>,
    inventory: &Inventory<'_>,
) -> Result<Entry<'a>> {
    let (name, id) = reference.split_once('@').ok_or(EnvFault)?;
    let source = doc["source"].as_str().ok_or(EnvFault)?;
    if !module(name)
        || !hex(id, 64)
        || doc["module_name"] != name
        || source.is_empty()
        || source.len() > guard::MAX_PROOF_BYTES
        || doc["toolchain"] != v.baseline.lean_toolchain
        || doc["mathlib_rev"] != json!(inventory.mathlib_rev)
        || doc.get("version_sha256").is_some_and(|value| value != id)
    {
        return Err(EnvFault);
    }
    let content = hash(source);
    if doc["content_sha256"] != content {
        return Err(EnvFault);
    }
    let deps = doc["dependencies"]
        .as_array()
        .ok_or(EnvFault)?
        .iter()
        .map(|d| d.as_str().ok_or(EnvFault))
        .collect::<Result<Vec<_>>>()?;
    if deps.len() > 256 || deps.iter().collect::<BTreeSet<_>>().len() != deps.len() {
        return Err(EnvFault);
    }
    let empty = json!([]);
    let builds = doc.get("static_imports").unwrap_or(&empty);
    if builds != &empty {
        for (key, value) in builds.as_object().ok_or(EnvFault)? {
            let digest = value.as_str().ok_or(EnvFault)?;
            if !module(key)
                || !hex(digest, 64)
                || !inventory
                    .required_builds
                    .contains(&format!("{key}@{digest}"))
            {
                return Err(EnvFault);
            }
        }
    }
    let version = hash(
        json!([
            name,
            content,
            v.baseline.lean_toolchain,
            inventory.mathlib_rev,
            deps,
            builds
        ])
        .to_string(),
    );
    if id != version && id != content {
        return Err(EnvFault);
    }
    Ok(Entry {
        name,
        source,
        version,
        deps,
    })
}
