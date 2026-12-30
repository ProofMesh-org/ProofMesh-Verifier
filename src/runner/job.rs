use super::{
    is_valid_runner_kind, parse_strict_json, read_optional_id, read_optional_pos_u64, JsonVal,
    ParsedRunnerJob, JOB_PROVENANCE_INT_KEYS, JOB_PROVENANCE_STR_KEYS, MAX_ARTIFACT_BYTES,
    MAX_MEMORY_MB, MAX_RUNNER_JOB_BYTES, MAX_TIMEOUT_SECS, MIN_MEMORY_MB, MIN_OUTPUT_BYTES,
};
use crate::protocol::{is_valid_protocol_identifier, is_valid_sha256_hex, Request, SCHEMA_VERSION};

/// Strictly validate `job_json` against `contracts/runner-v1/job.schema.json`.
/// When `expected_request` is `Some`, enforces `job.request_id == request.request_id`
/// and checks any echoed provenance fields match `expected_request`.
pub fn validate_runner_job_json(
    job_json: &str,
    expected_request: Option<&Request>,
) -> Result<ParsedRunnerJob, &'static str> {
    if job_json.is_empty()
        || job_json.len() > MAX_RUNNER_JOB_BYTES
        || job_json.as_bytes().contains(&0)
    {
        return Err("invalid runner job_json size or NUL byte");
    }
    let root = parse_strict_json(job_json.as_bytes())?;
    let map = root.as_object().ok_or("job must be a JSON object")?;

    for key in map.keys() {
        let allowed = matches!(
            key.as_str(),
            "schema_version"
                | "job_id"
                | "runner_kind"
                | "params"
                | "timeout_secs"
                | "resource_limits"
                | "input_content_sha256"
        ) || JOB_PROVENANCE_STR_KEYS.contains(&key.as_str())
            || JOB_PROVENANCE_INT_KEYS.contains(&key.as_str());
        if !allowed {
            return Err("unknown top-level job field");
        }
    }

    let schema_version = map
        .get("schema_version")
        .and_then(JsonVal::as_exact_u64)
        .ok_or("missing or invalid schema_version")?;
    if schema_version != u64::from(SCHEMA_VERSION) {
        return Err("unsupported job schema_version");
    }

    let job_id = map
        .get("job_id")
        .and_then(JsonVal::as_str)
        .filter(|s| is_valid_protocol_identifier(s))
        .ok_or("invalid job_id")?
        .to_owned();

    let runner_kind = map
        .get("runner_kind")
        .and_then(JsonVal::as_str)
        .filter(|s| is_valid_runner_kind(s))
        .ok_or("invalid runner_kind")?
        .to_owned();

    if map.get("params").and_then(JsonVal::as_object).is_none() {
        return Err("params must be a JSON object");
    }

    let timeout_secs = map
        .get("timeout_secs")
        .and_then(JsonVal::as_exact_u64)
        .filter(|&t| (1..=MAX_TIMEOUT_SECS).contains(&t))
        .ok_or("invalid timeout_secs")?;

    let limits = map
        .get("resource_limits")
        .and_then(JsonVal::as_object)
        .ok_or("resource_limits must be a JSON object")?;
    for key in limits.keys() {
        if !matches!(
            key.as_str(),
            "max_memory_mb" | "max_cpus" | "max_output_bytes" | "network"
        ) {
            return Err("unknown resource_limits field");
        }
    }
    let max_memory_mb = limits
        .get("max_memory_mb")
        .and_then(JsonVal::as_exact_u64)
        .filter(|&m| (MIN_MEMORY_MB..=MAX_MEMORY_MB).contains(&m))
        .ok_or("invalid resource_limits.max_memory_mb")?;
    let max_cpus = limits
        .get("max_cpus")
        .and_then(JsonVal::as_finite_f64)
        .filter(|&c| c > 0.0 && c <= super::MAX_CPUS as f64)
        .ok_or("invalid resource_limits.max_cpus")?;
    let max_output_bytes = limits
        .get("max_output_bytes")
        .and_then(JsonVal::as_exact_u64)
        .filter(|&b| (MIN_OUTPUT_BYTES..=MAX_ARTIFACT_BYTES).contains(&b))
        .ok_or("invalid resource_limits.max_output_bytes")?;
    let network = match limits.get("network") {
        None => "none".to_owned(),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or("resource_limits.network must be a string")?;
            if !matches!(s, "none" | "restricted") {
                return Err("resource_limits.network must be 'none' or 'restricted'");
            }
            s.to_owned()
        }
    };

    let project_id = read_optional_id(map, "project_id")?;
    let work_id = read_optional_id(map, "work_id")?;
    let bench_id = read_optional_id(map, "bench_id")?;
    let manifest_version = read_optional_id(map, "manifest_version")?;
    let request_id = read_optional_id(map, "request_id")?;
    let capability = read_optional_id(map, "capability")?;
    let environment_id = read_optional_id(map, "environment_id")?;
    let source_delivery_id = read_optional_id(map, "source_delivery_id")?;
    let work_version = read_optional_pos_u64(map, "work_version")?;
    let source_version = read_optional_pos_u64(map, "source_version")?;
    if source_delivery_id.is_some() != source_version.is_some() {
        return Err("source_delivery_id and source_version must be provided together");
    }

    let input_content_sha256 = match map.get("input_content_sha256") {
        None => None,
        Some(v) => {
            let s = v
                .as_str()
                .filter(|s| is_valid_sha256_hex(s))
                .ok_or("invalid input_content_sha256")?;
            Some(s.to_owned())
        }
    };

    if let Some(req) = expected_request {
        if request_id.as_deref() != Some(req.request_id.as_str()) {
            return Err("job request_id mismatch");
        }
        if project_id.as_deref().is_some_and(|v| v != req.project_id)
            || work_id.as_deref().is_some_and(|v| v != req.work_id)
            || work_version.is_some_and(|v| v != req.work_version)
            || bench_id.as_deref().is_some_and(|v| v != req.bench_id)
            || manifest_version
                .as_deref()
                .is_some_and(|v| v != req.manifest_version)
            || capability.as_deref().is_some_and(|v| v != req.capability)
            || environment_id
                .as_deref()
                .is_some_and(|v| v != req.environment_id)
        {
            return Err("job provenance does not match request");
        }
    }

    Ok(ParsedRunnerJob {
        job_id,
        runner_kind,
        timeout_secs,
        max_memory_mb,
        max_cpus,
        max_output_bytes,
        network,
        project_id,
        work_id,
        work_version,
        bench_id,
        manifest_version,
        request_id,
        capability,
        environment_id,
        source_delivery_id,
        source_version,
        input_content_sha256,
    })
}
