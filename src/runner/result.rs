use super::{
    is_valid_artifact_name, is_valid_media_type, is_valid_runner_kind, parse_strict_json,
    read_optional_id, read_optional_pos_u64, write_canonical_json, JsonVal, ParsedRunnerJob,
    ParsedRunnerResult, JOB_PROVENANCE_INT_KEYS, JOB_PROVENANCE_STR_KEYS, MAX_ARTIFACTS,
    MAX_ARTIFACT_BYTES, MAX_DIAGNOSTICS_LEN,
};
use crate::protocol::{
    is_valid_protocol_identifier, is_valid_sha256_hex, FailureClass, Outcome, Request,
    SCHEMA_VERSION,
};
use std::collections::BTreeSet;

/// Strictly validate `result.json` bytes against `contracts/runner-v1/result.schema.json`
/// (12 required fields, all 4 `allOf` invariants, provenance binding, and lexeme-preserving
/// canonical `result_sha256` verification via `verify_sha256(&core_bytes, expected_hex)`).
pub fn validate_runner_result_json(
    bytes: &[u8],
    expected_request: &Request,
    expected_job: &ParsedRunnerJob,
    verify_sha256: impl FnOnce(&[u8], &str) -> bool,
) -> Result<ParsedRunnerResult, &'static str> {
    let root = parse_strict_json(bytes)?;
    let JsonVal::Object(mut map) = root else {
        return Err("result must be a JSON object");
    };

    for key in map.keys() {
        let allowed = matches!(
            key.as_str(),
            "schema_version"
                | "job_id"
                | "runner_kind"
                | "ok"
                | "verdict"
                | "failure_class"
                | "trusted_execution"
                | "config_sha256"
                | "result_sha256"
                | "metrics"
                | "artifacts"
                | "diagnostics"
                | "summary"
        ) || JOB_PROVENANCE_STR_KEYS.contains(&key.as_str())
            || JOB_PROVENANCE_INT_KEYS.contains(&key.as_str());
        if !allowed {
            return Err("unknown top-level result field");
        }
    }

    let schema_version = map
        .get("schema_version")
        .and_then(JsonVal::as_exact_u64)
        .ok_or("missing or invalid schema_version")?;
    if schema_version != u64::from(SCHEMA_VERSION) {
        return Err("unsupported result schema_version");
    }

    let job_id = map
        .get("job_id")
        .and_then(JsonVal::as_str)
        .filter(|s| is_valid_protocol_identifier(s))
        .ok_or("invalid result job_id")?
        .to_owned();
    if job_id != expected_job.job_id {
        return Err("result job_id mismatch");
    }

    let runner_kind = map
        .get("runner_kind")
        .and_then(JsonVal::as_str)
        .filter(|s| is_valid_runner_kind(s))
        .ok_or("invalid result runner_kind")?
        .to_owned();
    if runner_kind != expected_job.runner_kind {
        return Err("result runner_kind mismatch");
    }

    let ok = map
        .get("ok")
        .and_then(JsonVal::as_bool)
        .ok_or("missing or invalid ok")?;
    let trusted_execution = map
        .get("trusted_execution")
        .and_then(JsonVal::as_bool)
        .ok_or("missing or invalid trusted_execution")?;

    let verdict = match map.get("verdict").and_then(JsonVal::as_str) {
        Some("passed") => Outcome::Passed,
        Some("failed") => Outcome::Failed,
        Some("not_run") => Outcome::NotRun,
        Some("infra_fault") => Outcome::InfraFault,
        _ => return Err("invalid verdict"),
    };

    let failure_class = match map.get("failure_class") {
        Some(JsonVal::Null) => None,
        Some(JsonVal::Str(s)) => match s.as_str() {
            "proof_rejected" => Some(FailureClass::ProofRejected),
            "resource_limit" => Some(FailureClass::ResourceLimit),
            "timeout" => Some(FailureClass::Timeout),
            "environment" => Some(FailureClass::Environment),
            "invalid_input" => Some(FailureClass::InvalidInput),
            _ => return Err("invalid failure_class"),
        },
        _ => return Err("missing or invalid failure_class"),
    };

    let config_sha256 = map
        .get("config_sha256")
        .and_then(JsonVal::as_str)
        .filter(|s| is_valid_sha256_hex(s))
        .ok_or("invalid config_sha256")?
        .to_owned();
    let result_sha256 = map
        .get("result_sha256")
        .and_then(JsonVal::as_str)
        .filter(|s| is_valid_sha256_hex(s))
        .ok_or("invalid result_sha256")?
        .to_owned();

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

    let project_id = read_optional_id(&map, "project_id")?;
    let work_id = read_optional_id(&map, "work_id")?;
    let bench_id = read_optional_id(&map, "bench_id")?;
    let manifest_version = read_optional_id(&map, "manifest_version")?;
    let request_id = read_optional_id(&map, "request_id")?;
    let capability = read_optional_id(&map, "capability")?;
    let environment_id = read_optional_id(&map, "environment_id")?;
    let source_delivery_id = read_optional_id(&map, "source_delivery_id")?;
    let work_version = read_optional_pos_u64(&map, "work_version")?;
    let source_version = read_optional_pos_u64(&map, "source_version")?;
    if source_delivery_id.is_some() != source_version.is_some() {
        return Err("source_delivery_id and source_version must be provided together");
    }
    if request_id.as_deref() != Some(expected_request.request_id.as_str()) {
        return Err("result request_id mismatch");
    }
    if project_id
        .as_deref()
        .is_some_and(|v| v != expected_request.project_id)
        || work_id
            .as_deref()
            .is_some_and(|v| v != expected_request.work_id)
        || work_version.is_some_and(|v| v != expected_request.work_version)
        || bench_id
            .as_deref()
            .is_some_and(|v| v != expected_request.bench_id)
        || manifest_version
            .as_deref()
            .is_some_and(|v| v != expected_request.manifest_version)
        || capability
            .as_deref()
            .is_some_and(|v| v != expected_request.capability)
        || environment_id
            .as_deref()
            .is_some_and(|v| v != expected_request.environment_id)
        || (expected_job.source_delivery_id.is_some()
            && source_delivery_id.is_some()
            && source_delivery_id != expected_job.source_delivery_id)
        || (expected_job.source_version.is_some()
            && source_version.is_some()
            && source_version != expected_job.source_version)
    {
        return Err("result provenance mismatch");
    }

    // All 4 `allOf` verdict invariants.
    match verdict {
        Outcome::Passed => {
            if !ok || failure_class.is_some() || !trusted_execution {
                return Err("passed verdict violates allOf invariants");
            }
        }
        Outcome::NotRun => {
            if ok || failure_class.is_some() || trusted_execution {
                return Err("not_run verdict violates allOf invariants");
            }
        }
        Outcome::Failed => {
            if ok || failure_class != Some(FailureClass::ProofRejected) || !trusted_execution {
                return Err("failed verdict violates allOf invariants");
            }
        }
        Outcome::InfraFault => {
            if ok
                || !matches!(
                    failure_class,
                    Some(
                        FailureClass::ResourceLimit
                            | FailureClass::Timeout
                            | FailureClass::Environment
                            | FailureClass::InvalidInput
                    )
                )
            {
                return Err("infra_fault verdict violates allOf invariants");
            }
        }
    }

    // Lexeme-preserving canonical core payload for `result_sha256`:
    // drop `result_sha256` and `metrics.duration_ms`, sort object keys by Unicode scalar
    // value (`BTreeMap`) and `artifacts` by `name`.
    map.remove("result_sha256");
    if let Some(JsonVal::Object(metrics_map)) = map.get_mut("metrics") {
        metrics_map.remove("duration_ms");
    }
    if let Some(JsonVal::Array(items)) = map.get_mut("artifacts") {
        items.sort_by(|a, b| {
            let name_a = a
                .as_object()
                .and_then(|m| m.get("name"))
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            let name_b = b
                .as_object()
                .and_then(|m| m.get("name"))
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            name_a.cmp(name_b)
        });
    }
    let mut core_bytes = Vec::with_capacity(bytes.len());
    write_canonical_json(&JsonVal::Object(map), &mut core_bytes);
    if !verify_sha256(&core_bytes, &result_sha256) {
        return Err("result_sha256 mismatch");
    }

    Ok(ParsedRunnerResult {
        job_id,
        runner_kind,
        ok,
        verdict,
        failure_class,
        trusted_execution,
        config_sha256,
        result_sha256,
        diagnostics,
        request_id,
    })
}

/// Produce the lexeme-preserving canonical core bytes for a `result.json` object
/// (dropping `result_sha256` and `metrics.duration_ms`, sorting keys and `artifacts`).
pub fn canonical_result_core_bytes(bytes: &[u8]) -> Result<Vec<u8>, &'static str> {
    let JsonVal::Object(mut map) = parse_strict_json(bytes)? else {
        return Err("result must be a JSON object");
    };
    map.remove("result_sha256");
    if let Some(JsonVal::Object(metrics_map)) = map.get_mut("metrics") {
        metrics_map.remove("duration_ms");
    }
    if let Some(JsonVal::Array(items)) = map.get_mut("artifacts") {
        items.sort_by(|a, b| {
            let name_a = a
                .as_object()
                .and_then(|m| m.get("name"))
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            let name_b = b
                .as_object()
                .and_then(|m| m.get("name"))
                .and_then(JsonVal::as_str)
                .unwrap_or("");
            name_a.cmp(name_b)
        });
    }
    let mut out = Vec::with_capacity(bytes.len());
    write_canonical_json(&JsonVal::Object(map), &mut out);
    Ok(out)
}
