use super::mutation::FORBIDDEN_AXIOM_PREFIXES;
use super::source::mask_canary_comments;
use super::*;

fn sample_payload_with(source: &str, sig: &str) -> LeanPayload {
    LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: "pmjob-real".into(),
            project_id: "proj-goldbach".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id: "gap-42".into(),
            work_version: 3,
            delivery_id: "vj_real".into(),
            capability: "lean4:l1".into(),
            environment_id: "lean436".into(),
            content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
        },
        source: source.into(),
        signatures: vec![sig.into()],
        allowed_imports: Some(BTreeSet::from(["Mathlib".into()])),
        required_modules: Default::default(),
        target_module: None,
        allow_sorry: false,
        resource_hint: None,
        submitter_member_id: None,
    }
}

#[test]
fn all_three_canary_mutations_are_protocol_valid_and_distinct() {
    let mut engine = CanaryEngine::default();
    let mut hashes = BTreeSet::new();
    for kind in CanaryKind::ALL {
        let (req, lease, payload) =
            engine.generate("draft-aabbccddeeff", "lean4:l1", "lean436", 100, 120, kind);
        req.validate().unwrap();
        lease.validate().unwrap();
        payload.validate().unwrap();
        assert!(!payload.allow_sorry);
        assert!(req.request_id.starts_with("pmjob-"));
        assert_ne!(req.project_id, "task-verify");
        assert!(hashes.insert(req.content_sha256));
        let masked = mask_canary_comments(&payload.source).expect("valid masked canary");
        assert_eq!(masked.len(), payload.source.len());
        match kind {
            CanaryKind::SorryInjection => assert!(masked.contains("sorry")),
            CanaryKind::ForbiddenAxiom => {
                assert!(FORBIDDEN_AXIOM_PREFIXES
                    .iter()
                    .any(|p| masked.contains(&format!("axiom {p}_"))));
                assert!(!masked.contains("axiom pm_ax_"));
            }
            CanaryKind::TypeMismatch => {
                assert!(
                    masked.contains("done")
                        || masked.contains("h_goal")
                        || masked.contains("∀ P : Prop, P")
                );
                assert!(!masked.contains("False.elim ?_"));
            }
        }
    }
}

#[test]
fn live_verified_sample_is_sampled_and_mutated_cleanly() {
    let mut engine = CanaryEngine::default();
    let src = "import Mathlib\nsection\nnamespace ProofMesh.Node_custom99\ntheorem goal (x : Nat) : x = x := by\n  rfl\nend ProofMesh.Node_custom99\nend\n";
    let live = sample_payload_with(src, "theorem goal (x : Nat) : x = x");
    engine.record_verified_sample(&live);
    assert_eq!(engine.samples.len(), 1);
    let (req, _, mutated) = engine.generate(
        "draft-112233445566",
        "lean4:l1",
        "lean436",
        200,
        120,
        CanaryKind::SorryInjection,
    );
    mutated.validate().unwrap();
    assert_eq!(req.project_id, "proj-goldbach");
    assert!(req.work_id.starts_with("gap-"));
    assert_eq!(req.work_version, 3);
    let masked = mask_canary_comments(&mutated.source).unwrap();
    assert!(masked.contains("theorem goal (x : Nat) : x = x"));
    assert!(!masked.contains("ProofMesh.Node_custom99"));
    assert!(masked.contains("sorry"));
}

#[test]
fn rejects_commented_sig_decoy_helpers_and_shared_blocks() {
    let mut engine = CanaryEngine::default();
    let sig = "theorem goal (n : Nat) : n = n";
    let poisoned_decoy = concat!(
        "import Mathlib\n",
        "section ProofMeshHelpers\n",
        "/- theorem goal (n : Nat) : n = n :=\nend Fake\n-/\n",
        "end ProofMeshHelpers\n",
        "namespace ProofMesh.Node_p1\n",
        "theorem goal (n : Nat) : n = n := by\n  rfl\n",
        "end ProofMesh.Node_p1\n",
    );
    engine.record_verified_sample(&sample_payload_with(poisoned_decoy, sig));
    assert!(engine.samples.is_empty());

    // Comment decoy even without ProofMeshHelpers must be rejected.
    let bare_decoy = concat!(
        "import Mathlib\n",
        "/- theorem goal (n : Nat) : n = n := by\nend Fake\n-/\n",
        "namespace ProofMesh.Node_p2\n",
        "theorem goal (n : Nat) : n = n := by\n  rfl\n",
        "end ProofMesh.Node_p2\n",
    );
    engine.record_verified_sample(&sample_payload_with(bare_decoy, sig));
    assert!(engine.samples.is_empty());

    // ProofMesh.Shared blocks must be rejected (X02 SEAM-01).
    let shared_block = concat!(
        "import Mathlib\n",
        "namespace ProofMesh.Shared\n",
        "def sneaky : Nat := 1\n",
        "end ProofMesh.Shared\n",
        "namespace ProofMesh.Node_p3\n",
        "theorem goal (n : Nat) : n = n := by\n  rfl\n",
        "end ProofMesh.Node_p3\n",
    );
    engine.record_verified_sample(&sample_payload_with(shared_block, sig));
    assert!(engine.samples.is_empty());

    // Forbidden strict_lean_tokens (e.g. macro/syntax/axiom) must be rejected (X02 SEAM-01).
    let colluding_macro = concat!(
        "import Mathlib\n",
        "-- macro sneaky\n",
        "namespace ProofMesh.Node_p4\n",
        "theorem goal (n : Nat) : n = n := by\n  rfl\n",
        "end ProofMesh.Node_p4\n",
    );
    engine.record_verified_sample(&sample_payload_with(colluding_macro, sig));
    assert!(engine.samples.is_empty());
}

#[test]
fn rejects_basic_lean_ambiguous_comment_nesting() {
    let mut engine = CanaryEngine::default();
    let sig = "theorem goal : True";
    for amb in ["/-/- -/", "/--/", "/-!/", "/-/"] {
        let src = format!(
            "import Mathlib\n{amb}\nnamespace ProofMesh.Node_a\ntheorem goal : True := by\n  trivial\nend ProofMesh.Node_a\n"
        );
        assert!(mask_canary_comments(&src).is_none(), "{amb}");
        engine.record_verified_sample(&sample_payload_with(&src, sig));
        assert!(engine.samples.is_empty(), "{amb}");
    }
}

#[test]
fn catches_midline_semicolon_scope_and_shadowing() {
    let mut engine = CanaryEngine::default();
    let sig = "theorem goal : True";
    let shadowing = concat!(
        "import Mathlib\n",
        "example : True := trivial; def False.elim (x : Nat) : x = x := rfl\n",
        "namespace ProofMesh.Node_s1\n",
        "theorem goal : True := by\n  trivial\n",
        "end ProofMesh.Node_s1\n",
    );
    engine.record_verified_sample(&sample_payload_with(shadowing, sig));
    assert!(engine.samples.is_empty());

    let midline_end = concat!(
        "import Mathlib\n",
        "namespace ProofMesh.Node_s2\n",
        "theorem goal : True := by\n  trivial; end Fake\n",
        "end ProofMesh.Node_s2\n",
    );
    engine.record_verified_sample(&sample_payload_with(midline_end, sig));
    assert!(engine.samples.is_empty());
}

#[test]
fn utf8_comments_preserve_exact_byte_offsets() {
    let mut engine = CanaryEngine::default();
    let sig = "theorem goal (x : ℕ) : ∀ y : ℕ, x ≤ x + y";
    let src = concat!(
        "import Mathlib\n",
        "-- ∀ α β : ℕ, α ≤ β ∧ β → α\n",
        "/- 注释 ∀ ℕ ≤ -/\n",
        "section\n",
        "namespace ProofMesh.Node_utf8\n",
        "theorem goal (x : ℕ) : ∀ y : ℕ, x ≤ x + y := by\n",
        "  omega\n",
        "end ProofMesh.Node_utf8\n",
        "end\n",
    );
    let live = sample_payload_with(src, sig);
    engine.record_verified_sample(&live);
    assert_eq!(engine.samples.len(), 1);
    for kind in CanaryKind::ALL {
        for seed in 0..4u64 {
            let (mutated, sigs) =
                mutate_sample(&engine.samples[0], kind, "12345678", seed).unwrap();
            assert_eq!(sigs, vec![sig.to_owned()]);
            assert!(mutated.contains(sig));
            assert!(mutated.contains("end ProofMesh.Node_12345678"));
        }
    }
}

#[test]
fn type_mismatch_variants_pass_strict_lean_tokens() {
    let seed = &cold_start_seeds()[0];
    for variant in 0..3u64 {
        let (mutated, _) =
            mutate_sample(seed, CanaryKind::TypeMismatch, "abcdef01", variant).unwrap();
        assert!(
            strict_lean_tokens(&mutated).is_empty(),
            "variant {variant} failed strict_lean_tokens: {:?}",
            strict_lean_tokens(&mutated)
        );
    }
}
