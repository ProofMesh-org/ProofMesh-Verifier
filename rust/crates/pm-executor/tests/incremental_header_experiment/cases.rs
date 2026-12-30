fn run_cases(plain: &Verifier<'_>, cached: &Verifier<'_>) {
    let runs = env::var("PM57_EXPERIMENT_RUNS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(5)
        .clamp(1, 100);
    let cases = [
        (
            "valid",
            "import Mathlib\n\ntheorem pm57Prime : Nat.Prime 2 := Nat.prime_two\n",
            "theorem pm57Prime : Nat.Prime 2",
            ["Mathlib"],
            true,
            None,
        ),
        (
            "invalid",
            "import Mathlib\n\ntheorem false_proof : False := by trivial\n",
            "theorem false_proof : False",
            ["Mathlib"],
            false,
            Some(ExecutionClass::LeanDiag),
        ),
        (
            "mismatched-import",
            "import Init\n\ntheorem pm57MustNotSeeMathlib : True := by\n  have h : Nat.Prime 2 := Nat.prime_two\n  trivial\n",
            "theorem pm57MustNotSeeMathlib : True",
            ["Init"],
            false,
            Some(ExecutionClass::LeanDiag),
        ),
    ];

    for (label, source, signature, allowed, expected_ok, expected_class) in cases {
        let allowed_imports = allowed.iter().map(|name| (*name).to_owned()).collect();
        let signatures = [signature];
        let module = Module {
            source,
            signatures: &signatures,
            allowed_imports: &allowed_imports,
            target_module: None,
        };
        let mut plain_elapsed = Vec::new();
        let mut cached_elapsed = Vec::new();
        let mut plain_rss = Vec::new();
        let mut cached_rss = Vec::new();
        let mut paired_delta = Vec::new();
        for run in 1..=runs {
            let stop = AtomicBool::new(false);
            let (cold, warm) = if run % 2 == 1 {
                (plain.verify(&module, &stop), cached.verify(&module, &stop))
            } else {
                let warm = cached.verify(&module, &stop);
                let cold = plain.verify(&module, &stop);
                (cold, warm)
            };
            assert_eq!(cold.ok, expected_ok, "plain {label} verdict changed");
            assert_eq!(warm.ok, expected_ok, "cached {label} verdict changed");
            assert_eq!(
                cold.execution_class, expected_class,
                "plain {label} class changed"
            );
            assert_eq!(
                warm.execution_class, expected_class,
                "cached {label} class changed"
            );
            assert!(cold.guard_ok && warm.guard_ok, "guard failed for {label}");
            assert!(
                cold.compiler_checked && warm.compiler_checked,
                "compiler did not check {label}"
            );
            assert_eq!(
                cold.guard_ok, warm.guard_ok,
                "guard result differs for {label}"
            );
            assert_eq!(
                cold.compiler_checked, warm.compiler_checked,
                "compiler check differs for {label}"
            );
            assert_eq!(
                cold.diagnostic, warm.diagnostic,
                "diagnostic differs for {label}"
            );
            assert_eq!(
                cold.lean_error_digest, warm.lean_error_digest,
                "error digest differs for {label}"
            );
            let cold_ms = cold.elapsed.as_millis();
            let warm_ms = warm.elapsed.as_millis();
            let cold_kb = cold
                .peak_rss_kb
                .expect("plain subprocess RSS was not measured");
            let warm_kb = warm
                .peak_rss_kb
                .expect("cached subprocess RSS was not measured");
            plain_elapsed.push(cold_ms);
            cached_elapsed.push(warm_ms);
            paired_delta.push(cold_ms as i128 - warm_ms as i128);
            plain_rss.push(cold_kb);
            cached_rss.push(warm_kb);
            println!(
                "case={label} run={run} plain_ok={} cached_ok={} class={:?} exact_diagnostic=true plain_ms={cold_ms} cached_ms={warm_ms} plain_rss_kb={cold_kb} cached_rss_kb={warm_kb}",
                cold.ok,
                warm.ok,
                cold.execution_class,
            );
        }
        print_summary(&format!("{label}-plain"), &plain_elapsed, &plain_rss);
        print_summary(&format!("{label}-cached"), &cached_elapsed, &cached_rss);
        println!(
            "summary case={label} paired_saved_p50_ms={} paired_saved_p95_ms={} paired_saved_min_ms={} paired_saved_max_ms={}",
            median_i128(&paired_delta),
            percentile(&paired_delta, 0.95),
            paired_delta.iter().min().unwrap(),
            paired_delta.iter().max().unwrap(),
        );
    }
}
