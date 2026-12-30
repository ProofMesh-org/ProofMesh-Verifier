use super::*;
use crate::protocol::Request;

fn sample_request() -> Request {
    Request {
        schema_version: 1,
        request_id: "runner-job-1".into(),
        project_id: "proj-1".into(),
        bench_id: "parity-725".into(),
        manifest_version: "0.1.0".into(),
        work_id: "work-1".into(),
        work_version: 1,
        delivery_id: "del-1".into(),
        capability: "lab725:holdout-check".into(),
        environment_id: "runner-v1".into(),
        content_sha256: "a".repeat(64),
    }
}

#[test]
fn strict_json_preserves_numeric_lexemes_and_rejects_dups_depth_and_surrogates() {
    let raw = br#"{
          "z": 1e-05,
          "a": 1e+20,
          "m": 1.0,
          "s": "hello \u4e16\u754c \n\t\"\\"
        }"#;
    let parsed = parse_strict_json(raw).expect("valid strict JSON");
    let mut out = Vec::new();
    write_canonical_json(&parsed, &mut out);
    assert_eq!(
        std::str::from_utf8(&out).unwrap(),
        "{\"a\":1e+20,\"m\":1.0,\"s\":\"hello 世界 \\n\\t\\\"\\\\\",\"z\":1e-05}"
    );

    // Duplicate keys rejected (including escaped equivalent).
    assert!(parse_strict_json(br#"{"a":1,"a":2}"#).is_err());
    assert!(parse_strict_json(br#"{"a":1,"\u0061":2}"#).is_err());
    // Non-finite numbers and NaN/Infinity rejected.
    assert!(parse_strict_json(br#"{"a":NaN}"#).is_err());
    assert!(parse_strict_json(br#"{"a":Infinity}"#).is_err());
    assert!(parse_strict_json(br#"{"a":1e309}"#).is_err());
    // Lone surrogates rejected; valid surrogate pair decoded to UTF-8.
    assert!(parse_strict_json(br#""\uD800""#).is_err());
    assert!(parse_strict_json(br#""\uDC00""#).is_err());
    let pair = parse_strict_json(br#""\uD83D\uDE00""#).unwrap();
    assert_eq!(pair, JsonVal::Str("😀".into()));
    // Depth > 128 rejected.
    let deep = format!("{}{}", "[".repeat(129), "]".repeat(129));
    assert!(parse_strict_json(deep.as_bytes()).is_err());
    let ok_depth = format!("{}{}", "[".repeat(128), "]".repeat(128));
    assert!(parse_strict_json(ok_depth.as_bytes()).is_ok());
}

#[test]
fn validate_job_enforces_schema_network_enum_and_request_binding() {
    let req = sample_request();
    let good = r#"{
            "schema_version": 1,
            "job_id": "runner-job-1",
            "runner_kind": "lab_probe",
            "params": {"n": 42},
            "timeout_secs": 30,
            "resource_limits": {
                "max_memory_mb": 256,
                "max_cpus": 0.5,
                "max_output_bytes": 65536,
                "network": "none"
            },
            "request_id": "runner-job-1",
            "capability": "lab725:holdout-check",
            "environment_id": "runner-v1"
        }"#;
    let parsed = validate_runner_job_json(good, Some(&req)).expect("valid job");
    assert_eq!(parsed.max_memory_mb, 256);
    assert_eq!(parsed.max_cpus, 0.5);
    assert_eq!(parsed.network, "none");

    // network: false must be rejected.
    let bad_net = good.replace("\"none\"", "false");
    assert!(validate_runner_job_json(&bad_net, Some(&req)).is_err());
    // network: "restricted" is allowed by job.schema.json.
    let restricted = good.replace("\"none\"", "\"restricted\"");
    assert_eq!(
        validate_runner_job_json(&restricted, Some(&req))
            .unwrap()
            .network,
        "restricted"
    );
    // Mismatched request_id rejected.
    let wrong_id = good.replace(
        "\"request_id\": \"runner-job-1\"",
        "\"request_id\": \"other\"",
    );
    assert!(validate_runner_job_json(&wrong_id, Some(&req)).is_err());
    // Unknown top-level field rejected.
    let extra = good.replace(
        "\"params\": {\"n\": 42},",
        "\"params\": {\"n\": 42}, \"extra\": 1,",
    );
    assert!(validate_runner_job_json(&extra, Some(&req)).is_err());
}

#[test]
fn canonical_result_core_drops_duration_and_sorts_artifacts_and_preserves_floats() {
    let raw = r#"{
            "schema_version": 1,
            "job_id": "j1",
            "runner_kind": "lab_probe",
            "ok": true,
            "verdict": "passed",
            "failure_class": null,
            "trusted_execution": true,
            "config_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "result_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "metrics": {"duration_ms": 999, "eps": 1e-05, "big": 1e+20, "one": 1.0},
            "artifacts": [
                {"name": "z/out.json", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bytes": 2, "media_type": "application/json"},
                {"name": "a/out.json", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bytes": 2, "media_type": "application/json"}
            ],
            "diagnostics": "ok",
            "summary": {"eps": 1e-05, "big": 1e+20, "one": 1.0}
        }"#;
    let core = canonical_result_core_bytes(raw.as_bytes()).unwrap();
    let text = std::str::from_utf8(&core).unwrap();
    assert!(!text.contains("result_sha256"));
    assert!(!text.contains("duration_ms"));
    assert!(text.contains(r#""big":1e+20,"eps":1e-05,"one":1.0"#));
    let pos_a = text.find("a/out.json").unwrap();
    let pos_z = text.find("z/out.json").unwrap();
    assert!(pos_a < pos_z, "artifacts must be sorted by name: {text}");
}
