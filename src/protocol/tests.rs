use super::{
    format_lease_id, is_valid_identifier, is_valid_protocol_identifier, needs_mathlib_in_source,
    ExecutionLease, FailureClass, Outcome, Receipt, Request, MAX_IDENTIFIER_LEN,
    PARITY_CAPABILITIES, SCHEMA_VERSION,
};

#[test]
fn canonical_protocol_identifier_matches_shared_test_vector() {
    for ok in [
        "alpha",
        "lab725:holdout-check",
        "lean4:l1-glue",
        "v0.1.0",
        "proj:2026",
        "0",
        &"a".repeat(MAX_IDENTIFIER_LEN),
    ] {
        assert!(is_valid_protocol_identifier(ok), "expected valid: {ok:?}");
        assert!(is_valid_identifier(ok), "expected valid: {ok:?}");
    }
    let too_long = "a".repeat(MAX_IDENTIFIER_LEN + 1);
    for bad in [
        "",
        ".",
        "..",
        "a..b",
        ".dot",
        "-dash",
        "_under",
        ":colon",
        "abc\n",
        "a/b",
        "a b",
        too_long.as_str(),
    ] {
        assert!(
            !is_valid_protocol_identifier(bad),
            "expected invalid: {bad:?}"
        );
        assert!(!is_valid_identifier(bad), "expected invalid: {bad:?}");
    }
    assert_eq!(PARITY_CAPABILITIES.len(), 8);
    assert!(PARITY_CAPABILITIES.contains(&"lean4:l1-draft"));
}

#[test]
fn receipt_accepts_invalid_input_under_infra_fault_and_rejects_elsewhere() {
    let req = Request {
        schema_version: SCHEMA_VERSION,
        request_id: "req-1".into(),
        project_id: "proj-1".into(),
        bench_id: "parity-725".into(),
        manifest_version: "0.1.0".into(),
        work_id: "work-1".into(),
        work_version: 1,
        delivery_id: "del-1".into(),
        capability: "lab725:holdout-check".into(),
        environment_id: "runner-v1".into(),
        content_sha256: "a".repeat(64),
    };
    let lease = ExecutionLease {
        lease_id: format_lease_id(1),
        request_id: "req-1".into(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 10,
        expires_at: 60,
    };
    let valid = Receipt::from_request_and_lease(
        &req,
        &lease,
        Outcome::InfraFault,
        Some(FailureClass::InvalidInput),
        false,
        Some("bad params".into()),
    );
    assert!(valid.validate().is_ok());
    assert_eq!(
        serde_json::to_string(&FailureClass::InvalidInput).unwrap(),
        "\"invalid_input\""
    );

    let bad_failed = Receipt::from_request_and_lease(
        &req,
        &lease,
        Outcome::Failed,
        Some(FailureClass::InvalidInput),
        true,
        None,
    );
    assert!(bad_failed.validate().is_err());

    let bad_passed = Receipt::from_request_and_lease(
        &req,
        &lease,
        Outcome::Passed,
        Some(FailureClass::InvalidInput),
        true,
        None,
    );
    assert!(bad_passed.validate().is_err());
}

#[test]
fn needs_mathlib_in_source_uses_canonical_comment_masker() {
    let empty: [&String; 0] = [];
    assert!(needs_mathlib_in_source(
        "theorem x : True := trivial",
        empty,
        false
    ));
    assert!(needs_mathlib_in_source(
        "/-/- -/\nimport Mathlib\n-- -/\ntheorem x : True := trivial",
        empty,
        true
    ));
    assert!(!needs_mathlib_in_source(
        "/- import Mathlib -/\nimport Init\ntheorem x : True := trivial",
        empty,
        true
    ));
    assert!(needs_mathlib_in_source(
        "/- unbalanced import Init",
        empty,
        true
    ));
    let mathlib = "Mathlib.Data.Nat.Basic".to_owned();
    assert!(needs_mathlib_in_source(
        "theorem x : True := trivial",
        [&mathlib],
        true
    ));
}
