use super::*;

pub(super) fn check_audit_and_template_parity() {
    let fx = WorkspaceFixture::create("parity");
    let spawns = Arc::new(AtomicUsize::new(0));
    let terminated = Arc::new(AtomicUsize::new(0));
    let seen_sources = Arc::new(Mutex::new(Vec::new()));
    let replies = Arc::new(Mutex::new(VecDeque::from([
        // 1. Clean passing proof with peak_rss_kb reporting.
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::Exited,
            exit_code: Some(0),
            signal: None,
            diagnostic: "'demo' depends on axioms: [propext]\nProofMeshSelfcheckLean:4.36.0\n"
                .into(),
            elapsed_ms: 150,
            peak_rss_kb: Some(77_414),
            child_isolated: true,
        }),
        // 2. Lean source error with line remapping across injected frozen bindings.
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::Exited,
            exit_code: Some(1),
            signal: None,
            diagnostic: "<stdin>:7:2: error: type mismatch\n".into(),
            elapsed_ms: 95,
            peak_rss_kb: Some(70_000),
            child_isolated: true,
        }),
        // 3. Forbidden axiom (sorryAx) rejected as LeanDiag.
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::Exited,
            exit_code: Some(0),
            signal: None,
            diagnostic: "'demo' depends on axioms: [sorryAx]\nProofMeshSelfcheckLean:4.36.0\n"
                .into(),
            elapsed_ms: 110,
            peak_rss_kb: Some(72_000),
            child_isolated: true,
        }),
        // 4. Child killed by SIGKILL (OOM) -> ResourceLimit.
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::Exited,
            exit_code: None,
            signal: Some(9),
            diagnostic: String::new(),
            elapsed_ms: 300,
            peak_rss_kb: Some(8_000_000),
            child_isolated: true,
        }),
        // 5. Template elaboration success.
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::Exited,
            exit_code: Some(0),
            signal: None,
            diagnostic:
                "\"ProofMeshBenchmarkLeanStarted\" : String\nProofMeshSelfcheckLean:4.36.0\n".into(),
            elapsed_ms: 120,
            peak_rss_kb: Some(75_000),
            child_isolated: true,
        }),
    ])));
    let factory = ScriptedFactory {
        banners: Mutex::new(VecDeque::from([Ok(fx.ready_banner(1001, 1))])),
        replies,
        seen_sources: Arc::clone(&seen_sources),
        spawns: Arc::clone(&spawns),
        terminated: Arc::clone(&terminated),
    };
    let pool = PrewarmPool::with_factory(base_config(false, 100), Box::new(factory)).unwrap();
    let verifier = fx.verifier();
    let allowed = BTreeSet::from(["Mathlib".to_owned()]);
    let stop = AtomicBool::new(false);
    let source = "import Mathlib\ntheorem demo : 1 + 1 = 2 := by decide\n";
    let module = Module {
        source,
        signatures: &["theorem demo : 1 + 1 = 2"],
        allowed_imports: &allowed,
        target_module: None,
    };

    // 1. Pass + peak RSS recorded + stripped source sent to supervisor.
    let v1 = verifier.verify_with_prewarm(&module, &pool, &stop);
    assert!(v1.ok && v1.guard_ok && v1.compiler_checked, "{v1:?}");
    assert_eq!(v1.peak_rss_kb, Some(77_414));
    assert!(v1.compile.is_some_and(|compile| compile <= v1.elapsed));
    assert_eq!(spawns.load(Ordering::SeqCst), 1);
    let sent = seen_sources.lock().unwrap()[0].clone();
    assert!(
        !sent.contains("import Mathlib"),
        "redundant preloaded import must be stripped: {sent}"
    );
    assert!(sent.contains("#print axioms demo"));
    assert!(sent.contains("ProofMeshSelfcheckLean:"));

    // 2. Source error remaps line 7 -> line 2 (5 injected frozen-binding lines removed).
    let v2 = verifier.verify_with_prewarm(&module, &pool, &stop);
    assert!(!v2.ok && v2.compiler_checked);
    assert_eq!(v2.execution_class, Some(ExecutionClass::LeanDiag));
    assert!(
        v2.diagnostic.contains("<stdin>:2:2: error: type mismatch"),
        "expected remapped line number, got: {}",
        v2.diagnostic
    );

    // 3. Forbidden axiom rejected.
    let v3 = verifier.verify_with_prewarm(&module, &pool, &stop);
    assert!(!v3.ok);
    assert_eq!(v3.execution_class, Some(ExecutionClass::LeanDiag));

    // 4. SIGKILL -> ResourceLimit.
    let v4 = verifier.verify_with_prewarm(&module, &pool, &stop);
    assert!(!v4.ok);
    assert_eq!(v4.execution_class, Some(ExecutionClass::ResourceLimit));

    // 5. Template verification passes.
    let tpl_src = "import Mathlib\ntheorem demo : 1 + 1 = 2 := by sorry\n";
    let tpl_mod = Module {
        source: tpl_src,
        signatures: &["theorem demo : 1 + 1 = 2"],
        allowed_imports: &allowed,
        target_module: None,
    };
    let t5 = verifier.verify_template_with_prewarm(&tpl_mod, &pool, &stop);
    assert!(
        t5.elaborated && t5.guard_ok && t5.compiler_checked,
        "{t5:?}"
    );
    assert_eq!(pool.stats().requests_served, 5);
    assert_eq!(spawns.load(Ordering::SeqCst), 1);

    pool.shutdown();
    assert_eq!(terminated.load(Ordering::SeqCst), 1);
}

pub(super) fn check_bubblewrap_bypass() {
    let fx = WorkspaceFixture::create("bwrap-bypass");
    let spawns = Arc::new(AtomicUsize::new(0));
    let factory = ScriptedFactory {
        banners: Mutex::new(VecDeque::from([Ok(fx.ready_banner(3001, 1))])),
        replies: Arc::new(Mutex::new(VecDeque::new())),
        seen_sources: Arc::new(Mutex::new(Vec::new())),
        spawns: Arc::clone(&spawns),
        terminated: Arc::new(AtomicUsize::new(0)),
    };
    let pool = PrewarmPool::with_factory(base_config(false, 100), Box::new(factory)).unwrap();
    let mut verifier = fx.verifier();
    verifier.sandbox = SandboxPolicy::Bubblewrap {
        bwrap_bin: abs_supervisor_path(),
        readonly_stdin: true,
    };
    let allowed = BTreeSet::from(["Mathlib".to_owned()]);
    let stop = AtomicBool::new(false);
    let module = Module {
        source: "import Mathlib\ntheorem demo : 1 + 1 = 2 := by decide\n",
        signatures: &["theorem demo : 1 + 1 = 2"],
        allowed_imports: &allowed,
        target_module: None,
    };

    // Bubblewrap must NEVER spawn or enter the unsandboxed prewarm supervisor;
    // it routes directly to cold execution (which fails here since fake-lean
    // does not exist, proving the cold path ran instead of prewarm).
    let verdict = verifier.verify_with_prewarm(&module, &pool, &stop);
    assert!(!verdict.ok);
    assert_eq!(
        spawns.load(Ordering::SeqCst),
        0,
        "Bubblewrap policy must not spawn prewarm supervisor"
    );
    assert_eq!(pool.stats().cold_fallbacks, 1);
}

pub(super) fn check_timeout_classification_and_peak_rss_parity() {
    let fx = WorkspaceFixture::create("timeout-parity");
    let terminated = Arc::new(AtomicUsize::new(0));
    let replies = Arc::new(Mutex::new(VecDeque::from([
        Err(SessionError::TimedOut),
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::TimedOut,
            exit_code: None,
            signal: None,
            diagnostic: "supervisor timeout output".into(),
            elapsed_ms: 100,
            peak_rss_kb: Some(41_000),
            child_isolated: true,
        }),
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::Exited,
            exit_code: Some(124),
            signal: None,
            diagnostic: "compiler emitted output before timeout".into(),
            elapsed_ms: 100,
            peak_rss_kb: Some(42_000),
            child_isolated: true,
        }),
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::Exited,
            exit_code: Some(143),
            signal: None,
            diagnostic: "compiler emitted output before SIGTERM timeout".into(),
            elapsed_ms: 100,
            peak_rss_kb: Some(43_000),
            child_isolated: true,
        }),
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::Cancelled,
            exit_code: None,
            signal: Some(15),
            diagnostic: "cancelled by caller".into(),
            elapsed_ms: 100,
            peak_rss_kb: Some(44_000),
            child_isolated: true,
        }),
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::OutputLimit,
            exit_code: None,
            signal: Some(15),
            diagnostic: "diagnostic output limit reached".into(),
            elapsed_ms: 100,
            peak_rss_kb: Some(45_000),
            child_isolated: true,
        }),
    ])));
    let factory = ScriptedFactory {
        banners: Mutex::new(VecDeque::from([
            Ok(fx.ready_banner(6001, 1)),
            Ok(fx.ready_banner(6002, 1)),
            Ok(fx.ready_banner(6003, 1)),
            Ok(fx.ready_banner(6004, 1)),
            Ok(fx.ready_banner(6005, 1)),
            Ok(fx.ready_banner(6006, 1)),
        ])),
        replies,
        seen_sources: Arc::new(Mutex::new(Vec::new())),
        spawns: Arc::new(AtomicUsize::new(0)),
        terminated: Arc::clone(&terminated),
    };
    let pool = PrewarmPool::with_factory(base_config(false, 100), Box::new(factory)).unwrap();
    let verifier = fx.verifier();
    let allowed = BTreeSet::from(["Mathlib".to_owned()]);
    let stop = AtomicBool::new(false);
    let module = Module {
        source: "import Mathlib\ntheorem demo : 1 + 1 = 2 := by decide\n",
        signatures: &["theorem demo : 1 + 1 = 2"],
        allowed_imports: &allowed,
        target_module: None,
    };

    let assert_timeout = |verdict: &pm_executor::verification::Verdict, peak_rss_kb| {
        assert!(verdict.timed_out, "expected timeout verdict: {verdict:?}");
        assert_eq!(
            verdict.execution_class,
            Some(ExecutionClass::ResourceLimit),
            "expected resource-limit timeout: {verdict:?}"
        );
        assert_eq!(verdict.peak_rss_kb, peak_rss_kb);
        assert!(verdict
            .compile
            .is_some_and(|compile| compile <= verdict.elapsed));
        assert!(!verdict.diagnostic.is_empty());
        assert!(!verdict.lean_error_digest.is_empty());
        let diagnostic = verdict.diagnostic.to_ascii_lowercase();
        assert!(diagnostic.contains("time") && diagnostic.contains("budget"));
    };

    let assert_non_timeout =
        |verdict: &pm_executor::verification::Verdict, class, peak_rss_kb, marker| {
            assert!(
                !verdict.timed_out,
                "unexpected timeout verdict: {verdict:?}"
            );
            assert_eq!(verdict.execution_class, Some(class));
            assert_eq!(verdict.peak_rss_kb, peak_rss_kb);
            assert!(verdict
                .compile
                .is_some_and(|compile| compile <= verdict.elapsed));
            assert!(!verdict.lean_error_digest.is_empty());
            assert!(verdict.diagnostic.to_ascii_lowercase().contains(marker));
        };

    assert_timeout(&verifier.verify_with_prewarm(&module, &pool, &stop), None);
    assert_timeout(
        &verifier.verify_with_prewarm(&module, &pool, &stop),
        Some(41_000),
    );
    assert_timeout(
        &verifier.verify_with_prewarm(&module, &pool, &stop),
        Some(42_000),
    );
    assert_timeout(
        &verifier.verify_with_prewarm(&module, &pool, &stop),
        Some(43_000),
    );
    assert_non_timeout(
        &verifier.verify_with_prewarm(&module, &pool, &stop),
        ExecutionClass::Transport,
        Some(44_000),
        "cancel",
    );
    assert_non_timeout(
        &verifier.verify_with_prewarm(&module, &pool, &stop),
        ExecutionClass::ResourceLimit,
        Some(45_000),
        "diagnostic",
    );

    pool.shutdown();
    assert_eq!(terminated.load(Ordering::SeqCst), 4);
}
