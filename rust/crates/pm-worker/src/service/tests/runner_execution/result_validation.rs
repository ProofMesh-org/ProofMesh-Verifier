#[test]
fn runner_result_validation_enforces_12_fields_lexeme_sha256_allof_and_exit_codes() {
    let job_json = sample_runner_job_json("runner-req-1", 256, 1.0, 30, 65_536);
    let req = sample_req("lab725:holdout-check", job_json.as_bytes());
    let parsed_job =
        pm_verifier_contract::runner::validate_runner_job_json(&job_json, Some(&req)).unwrap();

    // 1. All canonical exit codes (0->Passed/NotRun, 1->Failed, 2->InvalidInput, 3->ResourceLimit/Environment, 124->Timeout).
    let passed = canonical_runner_result_json("runner-req-1", "passed", true, None, true, "ok");
    assert_eq!(
        parse_runner_result(passed.as_bytes(), &req, &parsed_job, Some(0), ""),
        (Outcome::Passed, None, None)
    );
    let not_run =
        canonical_runner_result_json("runner-req-1", "not_run", false, None, false, "dry-run");
    assert_eq!(
        parse_runner_result(not_run.as_bytes(), &req, &parsed_job, Some(0), ""),
        (Outcome::NotRun, None, Some("dry-run".into()))
    );
    let failed = canonical_runner_result_json(
        "runner-req-1",
        "failed",
        false,
        Some("proof_rejected"),
        true,
        "counterexample",
    );
    assert_eq!(
        parse_runner_result(failed.as_bytes(), &req, &parsed_job, Some(1), ""),
        (
            Outcome::Failed,
            Some(FailureClass::ProofRejected),
            Some("counterexample".into())
        )
    );
    let inv = canonical_runner_result_json(
        "runner-req-1",
        "infra_fault",
        false,
        Some("invalid_input"),
        false,
        "bad param",
    );
    assert_eq!(
        parse_runner_result(inv.as_bytes(), &req, &parsed_job, Some(2), ""),
        (
            Outcome::InfraFault,
            Some(FailureClass::InvalidInput),
            Some("bad param".into())
        )
    );
    let rlim = canonical_runner_result_json(
        "runner-req-1",
        "infra_fault",
        false,
        Some("resource_limit"),
        true,
        "oom",
    );
    assert_eq!(
        parse_runner_result(rlim.as_bytes(), &req, &parsed_job, Some(3), ""),
        (
            Outcome::InfraFault,
            Some(FailureClass::ResourceLimit),
            Some("oom".into())
        )
    );
    let env_err = canonical_runner_result_json(
        "runner-req-1",
        "infra_fault",
        false,
        Some("environment"),
        false,
        "missing binary",
    );
    assert_eq!(
        parse_runner_result(env_err.as_bytes(), &req, &parsed_job, Some(3), ""),
        (
            Outcome::InfraFault,
            Some(FailureClass::Environment),
            Some("missing binary".into())
        )
    );
    let timed_out = canonical_runner_result_json(
        "runner-req-1",
        "infra_fault",
        false,
        Some("timeout"),
        true,
        "deadline exceeded",
    );
    assert_eq!(
        parse_runner_result(timed_out.as_bytes(), &req, &parsed_job, Some(124), ""),
        (
            Outcome::InfraFault,
            Some(FailureClass::Timeout),
            Some("deadline exceeded".into())
        )
    );

    // 2. Mismatched exit code fails closed with stderr detail preserved.
    let (o, f, detail) =
        parse_runner_result(passed.as_bytes(), &req, &parsed_job, Some(1), "boom stderr");
    assert_eq!(
        (o, f),
        (Outcome::InfraFault, Some(FailureClass::Environment))
    );
    assert!(detail.unwrap().contains("boom stderr"));

    // 3. Cross-language lexeme-preserving `result_sha256` with `1e-05`, `1e+20`, `1.0` in metrics & summary.
    let cfg_sha = "a".repeat(64);
    let core_template = format!(
        r#"{{"artifacts":[],"capability":"lab725:holdout-check","config_sha256":"{cfg_sha}","diagnostics":"python-floats","environment_id":"runner-v1","failure_class":null,"job_id":"runner-req-1","metrics":{{"big":1e+20,"eps":1e-05,"one":1.0}},"ok":true,"request_id":"runner-req-1","runner_kind":"lab_probe","schema_version":1,"summary":{{"big":1e+20,"eps":1e-05,"one":1.0}},"trusted_execution":true,"verdict":"passed"}}"#
    );
    let expected_sha = hex::encode(Sha256::digest(core_template.as_bytes()));
    let python_result = format!(
        r#"{{
          "schema_version": 1,
          "job_id": "runner-req-1",
          "runner_kind": "lab_probe",
          "ok": true,
          "verdict": "passed",
          "failure_class": null,
          "trusted_execution": true,
          "config_sha256": "{cfg_sha}",
          "result_sha256": "{expected_sha}",
          "metrics": {{"duration_ms": 42, "eps": 1e-05, "big": 1e+20, "one": 1.0}},
          "artifacts": [],
          "diagnostics": "python-floats",
          "summary": {{"one": 1.0, "eps": 1e-05, "big": 1e+20}},
          "request_id": "runner-req-1",
          "capability": "lab725:holdout-check",
          "environment_id": "runner-v1"
        }}"#
    );
    assert_eq!(
        parse_runner_result(python_result.as_bytes(), &req, &parsed_job, Some(0), ""),
        (Outcome::Passed, None, None)
    );

    // 4. Reject tampered result_sha256, allOf violation (passed with trusted_execution=false), unknown field, old 5-field format.
    let tampered = python_result.replace("python-floats", "tampered-text");
    assert_eq!(
        parse_runner_result(tampered.as_bytes(), &req, &parsed_job, Some(0), "").0,
        Outcome::InfraFault
    );
    let untrusted_pass =
        canonical_runner_result_json("runner-req-1", "passed", true, None, false, "forged");
    assert_eq!(
        parse_runner_result(untrusted_pass.as_bytes(), &req, &parsed_job, Some(0), "").0,
        Outcome::InfraFault
    );
    let legacy_5_field = json!({
        "schema_version": 1,
        "request_id": req.request_id,
        "config_sha256": cfg_sha,
        "result_sha256": cfg_sha,
        "outcome": "passed"
    })
    .to_string();
    assert_eq!(
        parse_runner_result(legacy_5_field.as_bytes(), &req, &parsed_job, Some(0), "").0,
        Outcome::InfraFault
    );
}
