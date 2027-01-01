//! Glue-only semantic admission. The Host binds two counts to content_sha256.
//! No Lean term, command, filename or import is supplied by the footer.
use crate::{probe::valid_declaration, ProbeOutcome};
use pm_verifier_domain::ExecutionClass;

const MARKER: &str = "pmReflectorV1 ";
const REPORT: &str = "ProofMeshReflectorV1:";
const SCRIPT: &str = include_str!("../../../../tools/reflector/SemanticProbe.lean");

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Disabled,
    Unavailable,
    Enabled,
}

/// Guard checks and frozen target resolution run on the unmodified input.
/// Only the exact final line in a standalone Node glue obligation is reserved.
/// Malformed directives remain invalid Lean, including on older executors.
pub(crate) fn expand(source: &mut String, targets: &[&str], original: &str) -> Mode {
    let [target] = targets else {
        return Mode::Disabled;
    };
    let Some(node) = target
        .strip_prefix("ProofMesh.Node_")
        .and_then(|s| s.strip_suffix(".goal"))
    else {
        return Mode::Disabled;
    };
    if node.is_empty()
        || !valid_declaration(target)
        || !node.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Mode::Disabled;
    }
    let Some((body, footer)) = source.trim_end_matches('\n').rsplit_once('\n') else {
        return Mode::Disabled;
    };
    let Some((n, old)) = footer.strip_prefix(MARKER).and_then(|s| s.split_once(' ')) else {
        return Mode::Disabled;
    };
    let (Ok(n), Ok(old)) = (n.parse::<usize>(), old.parse::<usize>()) else {
        return Mode::Disabled;
    };
    if n <= old
        || n > 4096
        || n - old > 64
        || footer != format!("{MARKER}{n} {old}")
        || !body.ends_with("\nend")
    {
        return Mode::Disabled;
    }
    source.truncate(body.len() + 1);
    // Capability only, never authorization. Check the guarded original,
    // including on the prewarm path where the imports have been stripped.
    // Run the ordinary compiler and audits even for an unsupported request.
    let available = crate::guard::check_import_header(
        original,
        None,
        None,
        crate::guard::MAX_COMMUNITY_IMPORTS,
    )
    .is_ok_and(|h| {
        h.errors.is_empty()
            && h.imports
                .iter()
                .any(|name| matches!(name.as_str(), "Lean" | "Mathlib"))
    });
    if !available {
        return Mode::Unavailable;
    }
    // Never insert imports into a job.
    let (_, script) = SCRIPT.split_once('\n').expect("probe has an import header");
    source.push_str(script);
    source.push_str(&format!(
        "\nrun_meta ProofMesh.Reflector.report ``{target} {n} {old}\n"
    ));
    Mode::Enabled
}

/// Probe reports cannot replace compiler, version, axiom, or timeout evidence.
/// Only successful strict compilation admits one closed, unambiguous result.
pub(crate) fn settle(base: ProbeOutcome, mode: Mode, diagnostic: &str) -> ProbeOutcome {
    if mode == Mode::Disabled || !matches!(base, ProbeOutcome::Checked) {
        return base;
    }
    // Do not consume a report when no trusted probe ran.
    let inconclusive = || ProbeOutcome::Failed {
        class: ExecutionClass::EnvFault,
        diagnostic: "REFLECTOR_PROBE_INCONCLUSIVE".into(),
    };
    if mode == Mode::Unavailable {
        return inconclusive();
    }
    let mut reports = diagnostic.lines().filter_map(|s| s.strip_prefix(REPORT));
    match (reports.next(), reports.next()) {
        (Some("PASS"), None) => base,
        (
            Some(
                code @ ("REFLECTOR_EQUIVALENT_TO_PARENT"
                | "REFLECTOR_DUPLICATE_CHILD"
                | "REFLECTOR_TRIVIAL_CHILD"
                | "REFLECTOR_UNUSED_CHILD"),
            ),
            None,
        ) => ProbeOutcome::Failed {
            class: ExecutionClass::LeanDiag,
            diagnostic: code.into(),
        },
        _ => inconclusive(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const GOAL: &str = "ProofMesh.Node_test.goal";
    // Non-Linux builders lack the production process sandbox. Exercise only
    // the fixed trusted test constants below, never a submitted module.
    #[cfg(not(target_os = "linux"))]
    fn compiler_fixture(lean: &std::path::Path, source: &str, ty: &str) -> ProbeOutcome {
        use crate::probe::{audit_axiom_reports, insert_frozen_bindings};
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let (mut wrapped, _, _) = insert_frozen_bindings(source, &[(GOAL, ty.to_owned())]);
        let mode = expand(&mut wrapped, &[GOAL], source);
        wrapped.push_str(&format!(
            "example : proofMeshExecutorExpectedType_0 := @{GOAL}\n#print axioms {GOAL}\n"
        ));
        wrapped.push_str("#eval IO.println (\"ProofMeshSelfcheckLean:\" ++ Lean.versionString)\n");
        let mut child = Command::new(lean)
            .args([
                "-M",
                "3072",
                "-j",
                "1",
                "-DmaxHeartbeats=400000",
                "-DautoImplicit=false",
                "--stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(wrapped.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let diag = String::from_utf8(out.stdout).unwrap();
        assert!(out.status.success(), "{diag}");
        assert!(diag.lines().any(|s| s == "ProofMeshSelfcheckLean:4.36.0"));
        settle(audit_axiom_reports(&diag, &[GOAL], true), mode, &diag)
    }

    #[test]
    #[ignore = "set PM_REFLECTOR_LEAN to the absolute path of a pinned Lean 4.36.0 binary"]
    fn real_lean_checks_glue_with_frozen_type_and_axioms() {
        let lean = std::path::PathBuf::from(std::env::var_os("PM_REFLECTOR_LEAN").unwrap());
        // Optional full Mathlib comparison requires a pinned LEAN_PATH.
        let mut cases = vec![
            ("Init", "(2 + 2 ≤ 4) → (4 ≤ 6) → 2 + 2 ≤ 6", "fun a b => Nat.le_trans a b", 0, None),
            ("Init", "(2 + 2 ≤ 4) → (4 ≤ 6) → 2 + 2 ≤ 6", "fun a b => Nat.le_trans a b", 2, Some("REFLECTOR_PROBE_INCONCLUSIVE")),
            ("Lean", "True → True", "fun a => a", 1, Some("REFLECTOR_EQUIVALENT_TO_PARENT")),
            ("Lean", "True → False → True ∧ False", "fun a b => ⟨a,b⟩", 2, Some("REFLECTOR_TRIVIAL_CHILD")),
            ("Lean", "True → True → True ∧ True", "fun a b => ⟨a,b⟩", 2, Some("REFLECTOR_DUPLICATE_CHILD")),
            ("Lean", "(∀ n : Nat, n * n ≥ n) → (∀ n : Nat, n * n * n ≥ n) → (∀ n : Nat, n * n ≥ n) ∧ (∀ n : Nat, n * n * n ≥ n)", "fun a b => ⟨a,b⟩", 2, None),
        ];
        if std::env::var_os("PM_REFLECTOR_MATHLIB").is_some() {
            cases.push((
                "Mathlib",
                "True → True",
                "fun a => a",
                1,
                Some("REFLECTOR_EQUIVALENT_TO_PARENT"),
            ));
        }
        for (module, ty, body, nargs, expected) in cases {
            let mut source = format!("import {module}\nsection\nnamespace ProofMesh.Node_test\ntheorem goal : {ty} := {body}\nend ProofMesh.Node_test\nend\n");
            if nargs > 0 {
                source.push_str(&format!("pmReflectorV1 {nargs} 0\n"));
            }
            #[cfg(not(target_os = "linux"))]
            let result = compiler_fixture(&lean, &source, ty);
            #[cfg(target_os = "linux")]
            let result = {
                use crate::probe::{execute_targets, Audit};
                use crate::{LeanProbe, Limits, SandboxPolicy, UNLIMITED_ADDRESS_SPACE};
                let directory = std::env::current_dir().unwrap();
                let probe = LeanProbe {
                    lean: &lean,
                    directory: &directory,
                    source: &source,
                    declaration: GOAL,
                    memory_mb: 3072,
                    threads: 1,
                };
                let lean_path = (module == "Mathlib")
                    .then(|| std::env::var_os("LEAN_PATH").expect("pinned Mathlib LEAN_PATH"));
                execute_targets(
                    &probe,
                    Limits {
                        timeout: std::time::Duration::from_secs(60),
                        output_bytes: 16384,
                        address_space_bytes: UNLIMITED_ADDRESS_SPACE,
                    },
                    &std::sync::atomic::AtomicBool::new(false),
                    Some("4.36.0"),
                    Audit::Strict(&[GOAL]),
                    &[(GOAL, ty.to_owned())],
                    None,
                    lean_path.as_deref(),
                    &SandboxPolicy::default(),
                    &[],
                )
                .unwrap_or_else(|_| panic!("timeout in {ty}"))
            };
            match (expected, result) {
                (None, ProbeOutcome::Checked) => (),
                (Some(code), ProbeOutcome::Failed { class, diagnostic }) => {
                    assert_eq!(code, diagnostic, "{module}: {ty}");
                    let class_expected = if code == "REFLECTOR_PROBE_INCONCLUSIVE" {
                        ExecutionClass::EnvFault
                    } else {
                        ExecutionClass::LeanDiag
                    };
                    assert_eq!(class, class_expected);
                }
                (_, other) => panic!("{ty}: {other:?}"),
            }
        }
    }
    #[test]
    fn cold_and_stripped_wrappers_check_only_complete_original_imports() {
        use crate::prewarm::strip_exact_prewarm_imports;
        for (imports, expected) in [
            (vec!["Init"], Mode::Unavailable),
            (vec!["Lean.Meta"], Mode::Unavailable),
            (vec!["Mathlib.Data.Nat.Basic"], Mode::Unavailable),
            (vec!["Lean"], Mode::Enabled),
            (vec!["Init", "Mathlib"], Mode::Enabled),
        ] {
            let header = imports
                .iter()
                .map(|i| format!("import {i}\n"))
                .collect::<String>();
            let imports = imports.into_iter().map(str::to_owned).collect::<Vec<_>>();
            let original =
                format!("/-\nimport Lean\n-/\n{header}section\nend\npmReflectorV1 1 0\n");
            let stripped = strip_exact_prewarm_imports(&original, &imports).unwrap();
            for mut input in [original.clone(), stripped] {
                let body = input
                    .strip_suffix("pmReflectorV1 1 0\n")
                    .unwrap()
                    .to_owned();
                assert_eq!(expand(&mut input, &[GOAL], &original), expected);
                assert!(input.starts_with(&body));
                assert!(!input.contains(MARKER));
                assert_eq!(input.contains("run_meta"), expected == Mode::Enabled);
                if expected == Mode::Unavailable {
                    assert_eq!(input, body);
                }
            }
        }
    }

    #[test]
    fn missing_probe_preserves_prior_failures_and_never_accepts_a_report() {
        let pass = "ProofMeshReflectorV1:PASS";
        assert!(
            matches!(settle(ProbeOutcome::Checked, Mode::Unavailable, pass),
            ProbeOutcome::Failed { class: ExecutionClass::EnvFault, diagnostic }
            if diagnostic == "REFLECTOR_PROBE_INCONCLUSIVE")
        );
        let bad = ProbeOutcome::Failed {
            class: ExecutionClass::LeanDiag,
            diagnostic: "bad proof".into(),
        };
        assert!(matches!(settle(bad, Mode::Unavailable, pass),
            ProbeOutcome::Failed { class: ExecutionClass::LeanDiag, diagnostic } if diagnostic == "bad proof"));
    }

    #[test]
    fn consumes_only_the_canonical_final_directive_and_strict_node_target() {
        let prefix = "import Lean\nsection\nnamespace ProofMesh.Node_test\ntheorem goal (x y : True) : True := x\nend ProofMesh.Node_test\nend\n";
        for footer in [
            "pmReflectorV1 1 1",
            "pmReflectorV1 65 0",
            "pmReflectorV1 2 0 --",
            "pmReflectorV1 2 0\nx",
            "pmReflectorV1 +1 0",
        ] {
            let mut input = format!("{prefix}{footer}\n");
            let original = input.clone();
            assert_eq!(expand(&mut input, &[GOAL], &original), Mode::Disabled);
            assert_eq!(input, original);
        }
        let mut input = format!("{prefix}pmReflectorV1 2 0\n");
        let original = input.clone();
        assert_eq!(expand(&mut input, &[], &original), Mode::Disabled);
        assert_eq!(expand(&mut input, &["goal"], &original), Mode::Disabled);
        assert_eq!(
            expand(&mut input, &["ProofMesh.Node_test.goal\nx"], &original),
            Mode::Disabled
        );
        assert_eq!(expand(&mut input, &[GOAL], &original), Mode::Enabled);
        assert!(input.starts_with(prefix));
        assert_eq!(input.matches("import Lean").count(), 1);
        assert!(
            input.ends_with("run_meta ProofMesh.Reflector.report ``ProofMesh.Node_test.goal 2 0\n")
        );
    }
    #[test]
    fn never_classify_bad_compilation_or_ambiguous_output_as_low_quality() {
        let report = "ProofMeshReflectorV1:REFLECTOR_DUPLICATE_CHILD\n";
        assert!(
            matches!(settle(ProbeOutcome::Checked, Mode::Enabled, report),
            ProbeOutcome::Failed {class: ExecutionClass::LeanDiag, diagnostic} if diagnostic == "REFLECTOR_DUPLICATE_CHILD")
        );
        assert!(matches!(
            settle(ProbeOutcome::Checked, Mode::Disabled, report),
            ProbeOutcome::Checked
        ));
        assert!(matches!(
            settle(
                ProbeOutcome::Checked,
                Mode::Enabled,
                "ProofMeshReflectorV1:PASS"
            ),
            ProbeOutcome::Checked
        ));
        for d in [
            "",
            "ProofMeshReflectorV1:OTHER",
            "ProofMeshReflectorV1:REFLECTOR_PROBE_INCONCLUSIVE",
            &report.repeat(2),
        ] {
            assert!(matches!(
                settle(ProbeOutcome::Checked, Mode::Enabled, d),
                ProbeOutcome::Failed {
                    class: ExecutionClass::EnvFault,
                    ..
                }
            ));
        }
        let timeout = ProbeOutcome::Failed {
            class: ExecutionClass::ResourceLimit,
            diagnostic: "deadline".into(),
        };
        assert!(matches!(
            settle(timeout, Mode::Enabled, report),
            ProbeOutcome::Failed {
                class: ExecutionClass::ResourceLimit,
                ..
            }
        ));
    }
}
