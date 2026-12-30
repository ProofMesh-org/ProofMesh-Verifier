use super::LeanLane::*;
use super::{mask_comments, mask_comments_with_line_depths, strict_lean_tokens};

#[test]
fn signature_limits_count_bytes_and_only_expand_single_l1() {
    use super::valid_signature_sizes as valid;
    let mut wide = "α".repeat(32 * 1024);
    assert!(valid(&[wide.as_str()], true));
    assert!(!valid(&[wide.as_str()], false));
    assert!(!valid(&[wide.as_str(), "small"], true));
    wide.push('a');
    assert!(!valid(&[wide], true));
    let old_limit = "a".repeat(16 * 1024);
    assert!(valid(&[old_limit.as_str(); 128], true));
    assert!(valid(&[old_limit.as_str()], false));
    assert!(!valid(&["x"; 129], true));
}

#[test]
fn builds_have_disjoint_environments_and_no_theorem_claims() {
    let lane = |e| super::LeanLane::from_scope("lean4:module-build", e);
    assert_eq!(lane("lean436:build-l1"), Some(BuildL1));
    assert_eq!(lane("lean436:build-l2"), Some(BuildL2));
    for bad in ["lean436", ":build-l2", "prod:build-l1-extra"] {
        assert_eq!(lane(bad), None);
    }
    assert!(BuildL1.valid_target(Some("Example.Module"), &[]));
    assert!(!BuildL2.valid_target(Some("../Example"), &[]));
    assert!(!BuildL1.valid_target(Some("Example"), &["theorem Example : True".into()]));
}

#[test]
fn heavy_proof_targets_are_frozen_and_specific() {
    let target = Some("Conjectures.Demo.Test");
    let signature = ["theorem Conjectures.Demo.Test : True".into()];
    for lane in [Axioms, L2, Certificate] {
        assert!(lane.valid_target(target, &signature));
        assert!(!lane.valid_target(None, &signature));
        assert!(!lane.valid_target(Some("Conjectures.Demo.Other"), &signature));
        assert!(!lane.valid_target(target, &[]));
    }
    assert!(Axioms.valid_target(Some("goal"), &["theorem goal : True".into()]));
    assert!(!L2.valid_target(Some("goal"), &["theorem goal : True".into()]));
    assert!(!Certificate.valid_target(
        target,
        &["theorem Conjectures.Demo.Test (h : True) : True".into()]
    ));
    assert!(L1Draft.is_l1_family() && L1Draft.is_draft());
    assert!(L1Glue.is_l1_family() && !L1Glue.is_draft());
    assert_eq!(
        super::LeanLane::from_scope("lean4:l1-glue", "lean436"),
        Some(L1Glue)
    );
    assert_eq!(L1Glue.name(), "L1_GLUE");
    assert_eq!(L1Glue.capacity_lane(), "L1");
    assert!(L1Glue.valid_target(None, &["theorem goal : True".into()]));
    assert!(!L1Glue.valid_target(None, &[]));
    assert_eq!(
        super::LeanLane::from_scope("lean4:l1-draft", "lean436"),
        Some(L1Draft)
    );
    assert!(L1Draft.valid_target(None, &["theorem goal : True".into()]));
    assert!(!L1Draft.valid_target(None, &[]));
}

#[test]
fn closure_is_an_explicit_non_draft_lane() {
    assert_eq!(
        super::LeanLane::from_scope("lean4:closure-v1", "lean436"),
        Some(Closure)
    );
    assert!(!Closure.is_l1_family());
    assert!(!Closure.is_draft());
    assert!(Closure.valid_target(None, &["theorem exported : True".into()]));
    assert!(!Closure.valid_target(
        Some("PmClosure.Consumer"),
        &["theorem exported : True".into()]
    ));
    assert!(!Closure.valid_target(None, &[]));
    assert_eq!(
        super::LeanLane::from_scope("lean4:closure-v1-extra", "lean436"),
        None
    );
}

#[test]
fn verifier_lanes_contract_matches_lean_lanes_and_parity_capabilities() {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../../contracts/verifier-lanes-v1.json"))
            .expect("valid verifier-lanes-v1.json");
    assert_eq!(doc["schema_version"].as_u64(), Some(1));

    let lanes = doc["lean_lanes"].as_array().expect("lean_lanes array");
    assert_eq!(lanes.len(), super::LeanLane::ALL.len());
    for (entry, &lane) in lanes.iter().zip(super::LeanLane::ALL.iter()) {
        assert_eq!(entry["lane"].as_str(), Some(lane.name()));
        let cap = entry["capability"].as_str().expect("capability");
        assert_eq!(lane.capabilities(), &[cap]);
        assert_eq!(entry["capacity_lane"].as_str(), Some(lane.capacity_lane()));
        assert_eq!(entry["is_l1_family"].as_bool(), Some(lane.is_l1_family()));
        assert_eq!(entry["is_draft"].as_bool(), Some(lane.is_draft()));
        assert_eq!(
            entry["deployable_specialized"].as_bool(),
            Some(!lane.is_l1_family())
        );
        let env = match entry["build_tier"].as_str() {
            Some(tier) => format!("lean436:{tier}"),
            None => "lean436".to_owned(),
        };
        assert_eq!(super::LeanLane::from_scope(cap, &env), Some(lane));
    }

    let parity: Vec<&str> = doc["parity_capabilities"]
        .as_array()
        .expect("parity_capabilities array")
        .iter()
        .map(|v| v.as_str().expect("string capability"))
        .collect();
    assert_eq!(parity.as_slice(), crate::protocol::PARITY_CAPABILITIES);
    for lane in super::LeanLane::ALL {
        for cap in lane.capabilities() {
            assert!(parity.contains(cap), "missing {cap} in parity_capabilities");
        }
    }
}

#[test]
fn mask_comments_matches_lean4_basic_578_585_rules() {
    // Depth-0 `/-` consumes the 3rd char: `/-/- -/` closes at `-/` leaving code visible!
    let bypass = "/-/- -/ theorem goal : False := sorry";
    let masked = mask_comments(bypass).expect("balanced");
    assert_eq!(masked.len(), bypass.len());
    assert!(masked.contains("theorem goal : False := sorry"));
    assert!(masked.starts_with("        theorem"));

    let import_bypass = "/-/- -/\nimport Evil\n-- -/";
    let (masked_imp, depths) = mask_comments_with_line_depths(import_bypass).expect("balanced");
    assert_eq!(masked_imp.len(), import_bypass.len());
    assert_eq!(depths, vec![0, 0, 0]);
    assert_eq!(masked_imp.lines().nth(1), Some("import Evil"));

    // `/--/` consumes 3rd char `-`, leaving `/` inside depth 1 -> unbalanced!
    assert_eq!(mask_comments("/--/ theorem x : True := trivial"), None);
    assert_eq!(mask_comments("/-/"), None);
    assert_eq!(mask_comments("/--/"), None);
    assert_eq!(mask_comments("/-!/"), None);
    assert_eq!(mask_comments("/-"), None);
    assert_eq!(mask_comments("-/"), None);
    assert_eq!(mask_comments("/- /-/- -/ -/"), None);

    // Single doc comment closed by `-/` (even after `--` inside block comment).
    let doc = "/--/ theorem x : True := trivial -- -/";
    let masked_doc = mask_comments(doc).expect("closed doc comment");
    assert_eq!(masked_doc.len(), doc.len());
    assert!(masked_doc.trim().is_empty());

    // Balanced edge cases per Basic.lean:578-585.
    for balanced in [
        "/-/-/",
        "/- /- -/ -/",
        "/- /--/ -/",
        "/--/- -/ -/",
        "/-! module doc -/",
        "/-- doc comment -/",
    ] {
        let m = mask_comments(balanced).unwrap_or_else(|| panic!("expected balanced: {balanced}"));
        assert_eq!(m.len(), balanced.len());
        assert!(m.trim().is_empty(), "{balanced:?} -> {m:?}");
    }
}

#[test]
fn mask_comments_preserves_utf8_byte_lengths_and_offsets() {
    let src = concat!(
        "-- ∀ x : ℕ, ∃ y, x ≤ y → α\n",
        "/- α /- β ∀ ∃ → ≤ ℕ -/ γ -/\n",
        "theorem goal (x : ℕ) : ∀ y : ℕ, x ≤ x + y := by\n",
        "  omega\n",
    );
    let masked = mask_comments(src).expect("balanced UTF-8 source");
    assert_eq!(masked.len(), src.len());
    let sig = "theorem goal (x : ℕ) : ∀ y : ℕ, x ≤ x + y";
    let pos = masked.find(sig).expect("signature visible");
    assert_eq!(&src[pos..pos + sig.len()], sig);

    // 3rd char after depth-0 `/-` is multi-byte UTF-8 (`α`, 2 bytes).
    let third_utf8 = "/-α/- -/ -/ theorem ok : True := trivial";
    let m = mask_comments(third_utf8).expect("balanced");
    assert_eq!(m.len(), third_utf8.len());
    let p = m.find("theorem ok").unwrap();
    assert_eq!(&third_utf8[p..p + 10], "theorem ok");
}

#[test]
fn mask_comments_handles_strings_chars_raw_strings_and_french_quotes() {
    // Regular string literals with escapes keep `--` and `/-` unmasked.
    let s = "def s := \"-- not \\\" /- comment\" -- real ∀ comment";
    let m = mask_comments(s).expect("balanced string");
    assert_eq!(m.len(), s.len());
    assert!(m.contains("\"-- not \\\" /- comment\""));
    assert!(!m.contains("real"));

    // Char literals (`'a'`, `'\''`, `'"'`) and postfix primes (`(f)'`, `'''`).
    let ch = "def a := 'a'\ndef q := '\\''\ndef d := '\"' -- masked\ndef p := (f)' + '''";
    let mch = mask_comments(ch).expect("balanced chars");
    assert_eq!(mch.len(), ch.len());
    assert!(mch.contains("'\"'"));
    assert!(mch.contains("'''"));
    assert!(!mch.contains("masked"));

    // French quotes `«...»` protect `--` and `/-` inside identifiers.
    let fq = "def «-- /-» : Nat := 1 -- tail";
    let mfq = mask_comments(fq).expect("balanced French quotes");
    assert_eq!(mfq.len(), fq.len());
    assert!(mfq.contains("«-- /-»"));
    assert!(!mfq.contains("tail"));

    // Unterminated string or French quote fails closed.
    assert_eq!(mask_comments("def s := \"unterminated"), None);
    assert_eq!(mask_comments("def «unterminated"), None);
    assert_eq!(mask_comments("def «no\nnewline»"), None);

    // Raw strings `r#"..."#` vs `r"..."` (`hashes == 0`).
    let raw = "def r1 := r#\"\" /- --\"# -- comment";
    let mraw = mask_comments(raw).expect("balanced raw string");
    assert_eq!(mraw.len(), raw.len());
    assert!(mraw.contains("r#\"\" /- --\"#"));
    assert!(!mraw.contains("comment"));
}

#[test]
fn strict_lean_tokens_enforces_whole_word_add_commands() {
    assert!(strict_lean_tokens("theorem t : True := add_le_add").is_empty());
    assert!(strict_lean_tokens("def my_add_aesop_rules := 1").is_empty());
    for bad in [
        "local add_aesop_rules safe Foo",
        "scoped add_decl_doc foo",
        "open X in add_aesop_rules safe Foo",
        "/- -/ add_aesop_rules safe Foo",
        "-- add_decl_doc foo",
    ] {
        assert!(!strict_lean_tokens(bad).is_empty(), "{bad}");
    }
}
