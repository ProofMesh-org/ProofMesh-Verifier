use crate::protocol::Request;
use crate::runner::{read_optional_id, read_optional_pos_u64, JsonVal, ParsedRunnerJob};
use std::collections::BTreeMap;

pub(super) fn validate(
    map: &BTreeMap<String, JsonVal>,
    expected_request: &Request,
    expected_job: &ParsedRunnerJob,
) -> Result<Option<String>, &'static str> {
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
    Ok(request_id)
}
