use pm_executor::guard::{check_import_header, MAX_PROOF_BYTES};
use std::{
    collections::BTreeSet,
    env,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

struct Case<'a> {
    source: &'a str,
    allowed: Option<&'a [&'a str]>,
    target: Option<&'a str>,
    limit: usize,
    imports: &'a [&'a str],
    errors: &'a [&'a str],
}

fn assert_case(case: Case<'_>) {
    let names = case
        .allowed
        .map(|set| set.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>());
    let check = check_import_header(case.source, names.as_ref(), case.target, case.limit).unwrap();
    assert_eq!(check.imports, case.imports);
    assert_eq!(check.errors, case.errors);
    if let Some(python) = env::var_os("PM_GUARD_REFERENCE_PYTHON") {
        // All fixtures avoid unrelated full-file diagnostics: compare the entire
        // Python error list, without filtering errors that the Rust test missed.
        let mut child=Command::new(python).current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."))
            .env("PYTHONDONTWRITEBYTECODE","1").args(["-c",r#"import sys
from proofmesh.guard import check_lean_source
source = sys.stdin.buffer.read().decode()
allowed = None if sys.argv[1]=='none' else set(sys.argv[4:])
r = check_lean_source(source, allowed_imports=allowed, target_module=sys.argv[2] or None,
                      max_community_imports=int(sys.argv[3]), require_theorem=False, single_file=True)
print(*r.imports, sep='\n') if r.imports else None
print('---')
print(*r.errors, sep='\n') if r.errors else None"#]).arg(if names.is_some(){"some"}else{"none"}).arg(case.target.unwrap_or("")).arg(case.limit.to_string()).args(case.allowed.unwrap_or(&[])).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(case.source.as_bytes())
            .unwrap();
        let old = child.wait_with_output().unwrap();
        assert!(old.status.success());
        let expected: Vec<_> = check
            .imports
            .iter()
            .map(String::as_str)
            .chain(["---"])
            .chain(check.errors.iter().map(String::as_str))
            .collect();
        assert_eq!(
            String::from_utf8(old.stdout)
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            expected
        );
    }
}

#[test]
fn input_and_header_contract() {
    assert_case(Case {
        source: concat!(
            "-- import Ignored\n",
            "/- α /- β -/ γ -/\r\n",
            "import\tMathlib.Data /- δ -/\n",
            "import Main\n",
            "import Statements\n",
            "import Lib.X\n",
            "import New.X\n",
        ),
        allowed: Some(&["Mathlib", "Main", "Statements"]),
        target: None,
        limit: 32,
        imports: &["Mathlib.Data", "Main", "Statements", "Lib.X", "New.X"],
        errors: &[],
    });
    assert_case(Case {
        source: "import Unknown\nimport Mathlib\n",
        allowed: Some(&["Mathlib"]),
        target: None,
        limit: 32,
        imports: &["Unknown", "Mathlib"],
        errors: &["line 1: import Unknown is not allowed"],
    });
    for (source, imports, errors) in [
        ("", vec![], vec!["proof file is empty"]),
        (
            "import Unknown\nimport Mathlib\n",
            vec!["Unknown", "Mathlib"],
            vec![
                "line 1: import Unknown is not allowed",
                "line 2: import Mathlib is not allowed",
            ],
        ),
        (
            "import Bad\n/- unmatched",
            vec!["Bad"],
            vec![
                "unbalanced comment in proof file",
                "line 1: import Bad is not allowed",
            ],
        ),
        (
            "-/\nimport Mathlib",
            vec![],
            vec![
                "unbalanced comment in proof file",
                "line 2: the word \"import\" appears after the import header lines",
            ],
        ),
        (
            "import Bad.Name.more-\nimport Mathlib",
            vec![],
            vec![
                "line 1: the word \"import\" appears after the import header lines",
                "line 2: the word \"import\" appears after the import header lines",
            ],
        ),
        (
            "theorem goal : True := by trivial\n-- αimportβ import_ _import\n/- import Main -/",
            vec![],
            vec![
                "line 2: the word \"import\" appears after the import header lines",
                "line 3: the word \"import\" appears after the import header lines",
            ],
        ),
        (
            "-- \0\r\n-- \u{2066}",
            vec![],
            vec![
                "proof file holds a NUL byte",
                "proof file holds control characters",
                "proof file holds invisible or direction-changing characters",
            ],
        ),
        ("-- \r", vec![], vec!["proof file holds control characters"]),
    ] {
        assert_case(Case {
            source,
            allowed: Some(&[]),
            target: None,
            limit: 32,
            imports: &imports,
            errors: &errors,
        });
    }
    let source="import Conjectures.A\nimport Conjectures.A\nimport Conjectures.B\nimport ResearchSupport.GRHSource.X\nimport Mathlib\nx\nimport Late";
    let imports = [
        "Conjectures.A",
        "Conjectures.A",
        "Conjectures.B",
        "ResearchSupport.GRHSource.X",
        "Mathlib",
    ];
    assert_case(Case {
        source,
        allowed: Some(&["Conjectures.A", "ResearchSupport.GRH"]),
        target: Some("Mathlib"),
        limit: 1,
        imports: &imports,
        errors: &[
            "line 3: import Conjectures.B is not allowed",
            "line 5: import Mathlib is not allowed",
            "community imports (2) exceed limit of 1",
            "line 7: the word \"import\" appears after the import header lines",
        ],
    });
    assert_case(Case {
        source,
        allowed: None,
        target: Some("Mathlib"),
        limit: 1,
        imports: &imports,
        errors: &[
            "community imports (2) exceed limit of 1",
            "line 7: the word \"import\" appears after the import header lines",
        ],
    });
}

#[test]
fn masked_header_and_raw_late_imports() {
    assert_case(Case {
        source: concat!(
            "\x1c\nimport/- gap -/Conjectures.A\r\nimport Conjectures.A\n",
            "import\u{a0}Main\n-- import Late",
        ),
        allowed: Some(&["Conjectures.A"]),
        target: None,
        limit: 1,
        imports: &["Conjectures.A", "Conjectures.A"],
        errors: &[
            "proof file holds control characters",
            "line 4: the word \"import\" appears after the import header lines",
            "line 5: the word \"import\" appears after the import header lines",
        ],
    });

    // An unmatched comment makes Python scan the entire header as raw text.
    assert_case(Case {
        source: "/- balanced -/\nimport Unknown\n/- open",
        allowed: Some(&[]),
        target: None,
        limit: 1,
        imports: &[],
        errors: &[
            "unbalanced comment in proof file",
            "line 2: the word \"import\" appears after the import header lines",
        ],
    });
}

#[test]
fn grh_allowlist_requires_a_dotted_descendant_and_excludes_self() {
    let imports = [
        "ResearchSupport.GRHSource.Nested.A",
        "ResearchSupport.GRHSource",
        "ResearchSupport.GRHSourceX.A",
        "ResearchSupport.GRHSource.Goal",
    ];
    let source = format!("import {}", imports.join("\nimport "));
    assert_case(Case {
        source: &source,
        allowed: Some(&["ResearchSupport.GRH"]),
        target: Some("ResearchSupport.GRHSource.Goal"),
        limit: 1,
        imports: &imports,
        errors: &[
            "line 2: import ResearchSupport.GRHSource is not allowed",
            "line 3: import ResearchSupport.GRHSourceX.A is not allowed",
            "line 4: import ResearchSupport.GRHSource.Goal is not allowed",
        ],
    });
}

#[test]
fn single_file_byte_limit_and_policy_arguments() {
    let limit = "α".repeat(MAX_PROOF_BYTES / 2);
    assert_case(Case {
        source: &limit,
        allowed: None,
        target: None,
        limit: 1,
        imports: &[],
        errors: &[],
    });
    assert_case(Case {
        source: &(limit + "a"),
        allowed: None,
        target: None,
        limit: 1024,
        imports: &[],
        errors: &["proof file exceeds 2097152 bytes (2 MiB)"],
    });
    for invalid in [0, 1025] {
        assert_eq!(
            check_import_header("", None, None, invalid).unwrap_err(),
            "max_community_imports must be an integer from 1 to 1024"
        );
    }
}

#[test]
fn empty_allowlist_has_no_implicit_exemptions_and_catches_lean4_comment_bypass() {
    for module in [
        "Mathlib",
        "Mathlib.Data.Nat.Basic",
        "Main",
        "Statements",
        "Lib.X",
        "New.X",
        "Init",
        "Std",
        "Lean",
        "Lake",
    ] {
        let src = format!("import {module}\n");
        let err = format!("line 1: import {module} is not allowed");
        assert_case(Case {
            source: &src,
            allowed: Some(&[]),
            target: None,
            limit: 32,
            imports: &[module],
            errors: &[&err],
        });
    }

    // Basic.lean:578-585 depth-0 3rd-char consumption: `/-/- -/` closes before `import Evil`.
    assert_case(Case {
        source: "/-/- -/\nimport Evil\n-- -/\n",
        allowed: Some(&[]),
        target: None,
        limit: 32,
        imports: &["Evil"],
        errors: &["line 2: import Evil is not allowed"],
    });
    assert_case(Case {
        source: "/-/-/\nimport Init\n",
        allowed: Some(&["Init"]),
        target: None,
        limit: 32,
        imports: &["Init"],
        errors: &[],
    });
    let empty = BTreeSet::new();
    for unbalanced in ["/-/", "/--/", "/-!/", "/- /-/- -/ -/"] {
        let check = check_import_header(unbalanced, Some(&empty), None, 32).unwrap();
        assert!(
            check
                .errors
                .iter()
                .any(|e| e == "unbalanced comment in proof file"),
            "{unbalanced:?}: {check:?}"
        );
    }
}
