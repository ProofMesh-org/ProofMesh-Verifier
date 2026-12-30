fn abs_supervisor_path() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\opt\proofmesh\pm-lean-prewarm")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/opt/proofmesh/pm-lean-prewarm")
    }
}

fn base_config(fallback_to_cold: bool, max_requests_per_parent: u64) -> PrewarmConfig {
    PrewarmConfig {
        supervisor_bin: abs_supervisor_path(),
        prewarm_imports: vec!["Mathlib".into()],
        startup_timeout: Duration::from_secs(10),
        max_requests_per_parent,
        fallback_to_cold,
    }
}

#[test]
fn eligibility_matches_exact_imports_and_preserves_line_numbers() {
    let prewarm = vec!["Mathlib".to_owned()];

    // Exact match: import line becomes blank line, preserving line count.
    let ok_src = "import Mathlib\n\ntheorem demo : 1 + 1 = 2 := by decide\n";
    let stripped = strip_exact_prewarm_imports(ok_src, &prewarm).expect("should be eligible");
    assert_eq!(stripped, "\n\ntheorem demo : 1 + 1 = 2 := by decide\n");
    assert_eq!(stripped.lines().count(), ok_src.lines().count());

    // Non-Mathlib file MUST NOT run in a Mathlib-prewarmed parent.
    let init_only = "import Init\ntheorem demo : True := trivial\n";
    assert!(strip_exact_prewarm_imports(init_only, &prewarm).is_none());

    // Extra imports beyond prewarm set fall back cleanly to cold execution.
    let extra = "import Mathlib\nimport Project.Extra\ntheorem demo : True := trivial\n";
    assert!(strip_exact_prewarm_imports(extra, &prewarm).is_none());

    // Comment/lexer tricks on the import line fail closed to cold execution.
    let tricky = "import Mathlib /- comment -/\ntheorem demo : True := trivial\n";
    assert!(strip_exact_prewarm_imports(tricky, &prewarm).is_none());
}

#[test]
fn config_validation_rejects_relative_paths_and_invalid_imports() {
    assert!(PrewarmPool::new(PrewarmConfig {
        supervisor_bin: PathBuf::from("relative/pm-lean-prewarm"),
        prewarm_imports: vec!["Mathlib".into()],
        startup_timeout: Duration::from_secs(10),
        max_requests_per_parent: 100,
        fallback_to_cold: true,
    })
    .is_err());

    assert!(PrewarmPool::new(PrewarmConfig {
        supervisor_bin: abs_supervisor_path(),
        prewarm_imports: vec![],
        startup_timeout: Duration::from_secs(10),
        max_requests_per_parent: 100,
        fallback_to_cold: true,
    })
    .is_err());

    assert!(PrewarmPool::new(PrewarmConfig {
        supervisor_bin: abs_supervisor_path(),
        prewarm_imports: vec!["Mathlib; rm -rf /".into()],
        startup_timeout: Duration::from_secs(10),
        max_requests_per_parent: 100,
        fallback_to_cold: true,
    })
    .is_err());
}
