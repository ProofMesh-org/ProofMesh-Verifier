mod canonical;
mod payload;
mod provenance;
mod verdict;

use super::{
    is_valid_runner_kind, parse_strict_json, JsonVal, ParsedRunnerJob, ParsedRunnerResult,
    JOB_PROVENANCE_INT_KEYS, JOB_PROVENANCE_STR_KEYS,
};
use crate::protocol::{is_valid_protocol_identifier, is_valid_sha256_hex, Request, SCHEMA_VERSION};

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
    let JsonVal::Object(map) = root else {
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

    let (verdict, failure_class) = verdict::parse(&map)?;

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

    payload::validate_metrics(&map)?;
    payload::validate_artifacts(&map)?;
    let diagnostics = payload::read_diagnostics_and_validate_summary(&map)?;
    let request_id = provenance::validate(&map, expected_request, expected_job)?;
    verdict::validate(verdict, failure_class, ok, trusted_execution)?;

    let core_bytes = canonical::core_bytes(map, bytes.len());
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
    let JsonVal::Object(map) = parse_strict_json(bytes)? else {
        return Err("result must be a JSON object");
    };
    Ok(canonical::core_bytes(map, bytes.len()))
}
