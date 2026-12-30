#[test]
fn lean_plan_deserializes_allowed_imports_and_enforces_scope() {
    let dir = tempfile::tempdir().unwrap();
    let src = "theorem goal : True := by trivial\n";
    let req = Request {
        capability: "lean4:l1-glue".into(),
        environment_id: "lean436".into(),
        content_sha256: hex::encode(Sha256::digest(src.as_bytes())),
        ..sample_req("lean4:l1-glue", src.as_bytes())
    };
    let doc = json!({
        "request": req,
        "source": src,
        "signatures": ["theorem goal : True"],
        "allowed_imports": ["Mathlib.Data.Nat.Basic", "Init"],
        "lean": dir.path().join("lean"),
        "directory": dir.path(),
        "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0",
        "manifest_sha256": "b".repeat(64),
        "memory_mb": MATHLIB_LEAN_MEMORY_MB
    });
    let Plan::Lean(plan) = serde_json::from_value::<Plan>(doc).unwrap() else {
        panic!("expected LeanPlan");
    };
    assert!(plan.allowed_imports.contains("Mathlib.Data.Nat.Basic"));
    assert!(plan.allowed_imports.contains("Init"));
    let cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l1-glue"),
        Some("lean436"),
        None,
    );
    assert!(validate_lean_plan(&plan, &req, &cfg));

    // Never infer L2 verdicts from L1 strict checker.
    let l2_req = Request {
        capability: "lean4:l2".into(),
        ..req
    };
    let l2_cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l2"),
        Some("lean436"),
        None,
    );
    assert!(!validate_lean_plan(&plan, &l2_req, &l2_cfg));
}

#[test]
fn lean_plan_accepts_l1_draft_with_allow_sorry() {
    let dir = tempfile::tempdir().unwrap();
    let src = "theorem goal : True := by sorry\n";
    let req = Request {
        capability: "lean4:l1-draft".into(),
        environment_id: "lean436".into(),
        content_sha256: hex::encode(Sha256::digest(src.as_bytes())),
        ..sample_req("lean4:l1-draft", src.as_bytes())
    };
    let doc = json!({
        "request": req,
        "source": src,
        "signatures": ["theorem goal : True"],
        "allowed_imports": ["Mathlib"],
        "lean": dir.path().join("lean"),
        "directory": dir.path(),
        "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0",
        "manifest_sha256": "b".repeat(64),
        "memory_mb": MATHLIB_LEAN_MEMORY_MB,
        "allow_sorry": true
    });
    let Plan::Lean(plan) = serde_json::from_value::<Plan>(doc).unwrap() else {
        panic!("expected LeanPlan");
    };
    let cfg = test_cfg(dir.path().to_path_buf(), None, Some("lean436"), None);
    assert!(validate_lean_plan(&plan, &req, &cfg));
    // Trusted L1 worker configured with PM_VERIFY_CAPABILITY=lean4:l1 also accepts lean4:l1-draft.
    let l1_cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l1"),
        Some("lean436"),
        None,
    );
    assert!(validate_lean_plan(&plan, &req, &l1_cfg));
    // Specialized worker capability must never accept lean4:l1-draft.
    let l2_cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lean4:l2"),
        Some("lean436"),
        None,
    );
    assert!(!validate_lean_plan(&plan, &req, &l2_cfg));
    // Formal lean4:l1 must never accept allow_sorry=true.
    let mut formal_req = req.clone();
    formal_req.capability = "lean4:l1".into();
    let mut formal_plan = plan;
    formal_plan.request = formal_req.clone();
    assert!(!validate_lean_plan(&formal_plan, &formal_req, &l1_cfg));

    let missing_metadata = json!({
        "request": req,
        "source": "theorem goal : True := by trivial\n",
        "signatures": ["theorem goal : True"],
        "lean": dir.path().join("lean"),
        "directory": dir.path(),
        "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0",
        "manifest_sha256": "b".repeat(64)
    });
    let Plan::Lean(unknown_metadata) = serde_json::from_value::<Plan>(missing_metadata).unwrap()
    else {
        panic!("expected LeanPlan");
    };
    assert!(unknown_metadata.mathlib_required);
    assert_eq!(unknown_metadata.memory_mb, MATHLIB_LEAN_MEMORY_MB);
}
