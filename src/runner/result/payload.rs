use crate::protocol::is_valid_sha256_hex;
use crate::runner::{
    is_valid_artifact_name, is_valid_media_type, JsonVal, MAX_ARTIFACTS, MAX_ARTIFACT_BYTES,
    MAX_DIAGNOSTICS_LEN,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn validate_metrics(map: &BTreeMap<String, JsonVal>) -> Result<(), &'static str> {
    // Validate `metrics`: object with exact u64 `duration_ms` and finite numbers elsewhere.
    let metrics = map
        .get("metrics")
        .and_then(JsonVal::as_object)
        .ok_or("metrics must be a JSON object")?;
    if metrics
        .get("duration_ms")
        .and_then(JsonVal::as_exact_u64)
        .is_none()
    {
        return Err("metrics.duration_ms must be an unsigned integer");
    }
    for (k, v) in metrics {
        if k == "duration_ms" {
            continue;
        }
        if v.as_finite_f64().is_none() {
            return Err("metrics values must be finite JSON numbers");
        }
    }
    Ok(())
}

pub(super) fn validate_artifacts(map: &BTreeMap<String, JsonVal>) -> Result<(), &'static str> {
    // Validate `artifacts`: array <= 128 items, exact 4 fields, unique valid names.
    let artifacts = match map.get("artifacts") {
        Some(JsonVal::Array(arr)) => arr,
        _ => return Err("artifacts must be a JSON array"),
    };
    if artifacts.len() > MAX_ARTIFACTS {
        return Err("artifacts exceeds maximum count");
    }
    let mut seen_names = BTreeSet::new();
    for item in artifacts {
        let a_map = item
            .as_object()
            .ok_or("artifact entry must be a JSON object")?;
        if a_map.len() != 4 {
            return Err("artifact entry must contain exact 4 required fields");
        }
        let name = a_map
            .get("name")
            .and_then(JsonVal::as_str)
            .filter(|s| is_valid_artifact_name(s))
            .ok_or("invalid artifact name")?;
        if !seen_names.insert(name.to_owned()) {
            return Err("duplicate artifact name");
        }
        if a_map
            .get("sha256")
            .and_then(JsonVal::as_str)
            .is_none_or(|s| !is_valid_sha256_hex(s))
        {
            return Err("invalid artifact sha256");
        }
        if a_map
            .get("bytes")
            .and_then(JsonVal::as_exact_u64)
            .is_none_or(|b| b > MAX_ARTIFACT_BYTES)
        {
            return Err("invalid artifact bytes");
        }
        if a_map
            .get("media_type")
            .and_then(JsonVal::as_str)
            .is_none_or(|s| !is_valid_media_type(s))
        {
            return Err("invalid artifact media_type");
        }
    }
    Ok(())
}

pub(super) fn read_diagnostics_and_validate_summary(
    map: &BTreeMap<String, JsonVal>,
) -> Result<String, &'static str> {
    let diagnostics = map
        .get("diagnostics")
        .and_then(JsonVal::as_str)
        .filter(|s| s.chars().count() <= MAX_DIAGNOSTICS_LEN)
        .ok_or("invalid diagnostics")?
        .to_owned();

    if let Some(summary) = map.get("summary") {
        if summary.as_object().is_none() {
            return Err("summary must be a JSON object");
        }
    }
    Ok(diagnostics)
}
