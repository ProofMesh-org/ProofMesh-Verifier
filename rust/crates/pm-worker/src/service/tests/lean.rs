use super::*;

#[test]
fn closure_generation_failures_are_infrastructure_not_proof_rejections() {
    for class in [
        Some(ExecutionClass::LeanDiag),
        Some(ExecutionClass::EnvFault),
        None,
    ] {
        assert_eq!(
            failure_class_for_closure(class, "generated module failed"),
            FailureClass::Environment
        );
    }
    assert_eq!(
        failure_class_for_closure(Some(ExecutionClass::ResourceLimit), "memory ceiling"),
        FailureClass::ResourceLimit
    );
    assert_eq!(
        failure_class_for_closure(Some(ExecutionClass::ResourceLimit), "time budget exceeded"),
        FailureClass::Timeout
    );
    assert_eq!(
        failure_class_for_closure(Some(ExecutionClass::Transport), "cancelled"),
        FailureClass::Timeout
    );
}

#[test]
fn closure_plan_is_not_admitted_to_generic_workers() {
    let dir = tempfile::tempdir().unwrap();
    let src = r#"{"policy":"closure-v1"}"#;
    let req = sample_req("lean4:closure-v1", src.as_bytes());
    let doc = json!({
        "request": req,
        "source": src,
        "signatures": ["theorem exported : True"],
        "allowed_imports": [],
        "lean": dir.path().join("lean"),
        "directory": dir.path(),
        "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0",
        "manifest_sha256": "b".repeat(64)
    });
    let Plan::Lean(plan) = serde_json::from_value::<Plan>(doc).unwrap() else {
        panic!("expected LeanPlan");
    };
    let generic = test_cfg(dir.path().to_path_buf(), None, Some("runner-v1"), None);
    assert!(!validate_lean_plan(&plan, &req, &generic));
}

#[test]
fn non_diag_lean_failures_preserve_timeout_and_resource_limit_classes() {
    assert_eq!(
        failure_class_for_non_diag(
            Some(ExecutionClass::ResourceLimit),
            "probe exceeded its time budget"
        ),
        FailureClass::Timeout
    );
    assert_eq!(
        failure_class_for_non_diag(
            Some(ExecutionClass::ResourceLimit),
            "verification deadline exceeded"
        ),
        FailureClass::Timeout
    );
    assert_eq!(
        failure_class_for_non_diag(
            Some(ExecutionClass::ResourceLimit),
            "INTERNAL PANIC: out of memory"
        ),
        FailureClass::ResourceLimit
    );
    assert_eq!(
        failure_class_for_non_diag(Some(ExecutionClass::Transport), "probe cancelled"),
        FailureClass::Timeout
    );
    assert_eq!(
        failure_class_for_non_diag(Some(ExecutionClass::EnvFault), "missing lean binary"),
        FailureClass::Environment
    );
    assert_eq!(
        failure_class_for_non_diag(None, "unknown"),
        FailureClass::Environment
    );
}
