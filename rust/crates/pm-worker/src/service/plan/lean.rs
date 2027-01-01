//! Validate the deployed baseline and execute Lean plans.
use super::*;

pub(in crate::service) fn failure_class_for_non_diag(
    class: Option<ExecutionClass>,
    diagnostic: &str,
) -> FailureClass {
    match class {
        // Source/proof diagnostics must remain terminal input failures even if
        // a future caller reaches this non-diagnostic fallback.
        Some(ExecutionClass::LeanDiag) => FailureClass::ProofRejected,
        Some(ExecutionClass::ResourceLimit) => {
            // Only executor-generated timeout messages count. Compiler output
            // from an OOM may itself quote words such as "time budget".
            if matches!(
                diagnostic,
                "workspace lock deadline exceeded"
                    | "module build deadline exceeded"
                    | "verification deadline exceeded"
                    | "probe exceeded its time budget"
                    | "compiler process exceeded its sandbox time budget"
                    | "time budget exceeded"
            ) {
                FailureClass::Timeout
            } else {
                FailureClass::ResourceLimit
            }
        }
        Some(ExecutionClass::Transport) => FailureClass::Timeout,
        _ => FailureClass::Environment,
    }
}

/// Closure module generation and consumer auditing are infrastructure checks.
/// Their Lean diagnostics must never be attributed to the submitter.
pub(in crate::service) fn failure_class_for_closure(
    class: Option<ExecutionClass>,
    diagnostic: &str,
) -> FailureClass {
    match failure_class_for_non_diag(class, diagnostic) {
        FailureClass::ProofRejected => FailureClass::Environment,
        failure => failure,
    }
}

fn check_required(
    verifier: &Verifier<'_>,
    required: &[&str],
    stop: &AtomicBool,
) -> Result<(), (FailureClass, BTreeSet<String>)> {
    let start = Instant::now();
    let probe_imports = |chunk: &[&str]| {
        let timeout = verifier.limits.timeout.saturating_sub(start.elapsed());
        if timeout.is_zero() {
            return Err(FailureClass::Timeout);
        }
        let probe = Verifier {
            lean: verifier.lean,
            lake: verifier.lake,
            directory: verifier.directory,
            workspace_lock: verifier.workspace_lock,
            baseline: verifier.baseline,
            memory_mb: verifier.memory_mb,
            threads: verifier.threads,
            limits: Limits {
                timeout,
                ..verifier.limits
            },
            sandbox: verifier.sandbox.clone(),
        };
        probe
            .check_environment_diagnostic(chunk, stop)
            .map(|_| ())
            .map_err(|(class, diagnostic)| failure_class_for_non_diag(Some(class), &diagnostic))
    };
    for chunk in required.chunks(pm_executor::guard::MAX_COMMUNITY_IMPORTS) {
        if let Err(class) = probe_imports(chunk) {
            let mut missing = BTreeSet::new();
            if class == FailureClass::Environment {
                // A broken combination is not evidence against any one import.
                // Isolate only the failed chunk within the original deadline.
                for &name in chunk {
                    if chunk.len() > 1 {
                        match probe_imports(&[name]) {
                            Ok(()) => continue,
                            Err(FailureClass::Environment) => (),
                            Err(_) => break,
                        }
                    }
                    missing.insert(name.to_owned());
                }
            }
            return Err((class, missing));
        }
    }
    Ok(())
}

pub(super) fn execute_lean(
    plan: &LeanPlan,
    cfg: &ServiceConfig,
    cancel: &AtomicBool,
) -> DispatchOutcome {
    let lock_path = cfg
        .workspace_lock
        .clone()
        .unwrap_or_else(|| plan.directory.join(".workspace.lock"));
    let verifier = Verifier {
        lean: &plan.lean,
        lake: plan.lake.as_deref(),
        directory: &plan.directory,
        workspace_lock: &lock_path,
        baseline: TrustedBaseline {
            lean_toolchain: &plan.toolchain,
            lake_manifest_sha256: &plan.manifest_sha256,
            project_revision: &plan.revision,
        },
        memory_mb: plan.memory_mb,
        threads: plan.threads,
        limits: Limits {
            timeout: Duration::from_secs(plan.timeout_secs),
            output_bytes: 65_536,
            address_space_bytes: pm_executor::UNLIMITED_ADDRESS_SPACE,
        },
        sandbox: cfg.sandbox.clone(),
    };
    let required: Vec<&str> = plan.required_modules.iter().map(String::as_str).collect();
    if let Err((class, withdraw_modules)) = check_required(&verifier, &required, cancel) {
        return DispatchOutcome {
            withdraw_modules,
            ..DispatchOutcome::new(Outcome::InfraFault, Some(class), None)
        };
    }
    let signatures: Vec<&str> = plan.signatures.iter().map(String::as_str).collect();
    let module = Module {
        source: &plan.source,
        signatures: &signatures,
        allowed_imports: &plan.allowed_imports,
        target_module: plan.target_module.as_deref(),
    };
    if LeanLane::from_scope(&plan.request.capability, &plan.request.environment_id)
        == Some(LeanLane::Closure)
    {
        let Some(cache_path) = closure_cache_path() else {
            return DispatchOutcome::env_fault(None);
        };
        if verifier
            .baseline
            .validate_deployed(verifier.directory)
            .is_err()
        {
            return DispatchOutcome::env_fault(None);
        }
        let started = Instant::now();
        let outcome = match pm_executor::closure::verify(&verifier, &module, &cache_path, cancel) {
            Ok(result)
                if result.verdict.ok
                    && result.verdict.guard_ok
                    && result.verdict.compiler_checked =>
            {
                DispatchOutcome::new(
                    Outcome::Passed,
                    None,
                    Some(format!("sha256:{}", result.artifacts_sha256)),
                )
            }
            Ok(result) => DispatchOutcome::new(
                Outcome::InfraFault,
                Some(failure_class_for_closure(
                    result.verdict.execution_class,
                    &result.verdict.diagnostic,
                )),
                detail_from_diagnostic(&result.verdict.diagnostic),
            ),
            Err(_) => DispatchOutcome::env_fault(None),
        };
        return outcome.with_metrics(started.elapsed(), None);
    }
    if let Some(specialized) = &cfg.specialized {
        let started = Instant::now();
        let (outcome, failure, detail) =
            specialized.execute(verifier, &module, &plan.request, cancel);
        return DispatchOutcome::new(outcome, failure, detail)
            .with_metrics(started.elapsed(), None);
    }
    // Attribute only the process peak, never memory.current or group OOM counts.
    // Report the smaller of the Lean -M setting and any visible finite ceiling.
    let sample = pm_executor::capacity::sample_memory(&cfg.proc_path, &cfg.cgroups_path);
    let memory_limit_mb = sample
        .total_bytes
        .filter(|_| sample.cgroup_limited == Some(true) && !sample.cgroup_read_error)
        .map(|bytes| (bytes >> 20).min(u64::from(plan.memory_mb)) as u32)
        .unwrap_or(plan.memory_mb);
    if plan.allow_sorry {
        let result = verifier.verify_template(&module, cancel);
        let detail = detail_from_diagnostic(&result.diagnostic);
        let out = if result.elaborated && result.guard_ok && result.compiler_checked {
            DispatchOutcome::new(Outcome::Passed, None, None)
        } else if result.execution_class == Some(ExecutionClass::LeanDiag) {
            DispatchOutcome::new(Outcome::Failed, Some(FailureClass::ProofRejected), detail)
        } else {
            let class = failure_class_for_non_diag(result.execution_class, &result.diagnostic);
            DispatchOutcome::new(Outcome::InfraFault, Some(class), detail)
        };
        DispatchOutcome {
            compile_ms: result.compile.map(|d| d.as_millis() as u64),
            memory_limit_mb: result.compile.map(|_| memory_limit_mb),
            ..out.with_metrics(result.elapsed, result.peak_rss_kb)
        }
    } else {
        let result = verifier.verify(&module, cancel);
        let detail = detail_from_diagnostic(&result.diagnostic);
        let out = if result.ok && result.guard_ok && result.compiler_checked {
            DispatchOutcome::new(Outcome::Passed, None, None)
        } else if result.counts_toward_job_outcome() {
            if let Err((class, withdraw_modules)) = check_required(&verifier, &required, cancel) {
                DispatchOutcome {
                    withdraw_modules,
                    ..DispatchOutcome::new(Outcome::InfraFault, Some(class), None)
                }
            } else {
                DispatchOutcome::new(Outcome::Failed, Some(FailureClass::ProofRejected), detail)
            }
        } else {
            let class = failure_class_for_non_diag(result.execution_class, &result.diagnostic);
            let withdraw_modules = if class == FailureClass::Environment && result.guard_ok {
                check_required(&verifier, &required, cancel)
                    .err()
                    .map(|(_, m)| m)
                    .unwrap_or_default()
            } else {
                BTreeSet::new()
            };
            DispatchOutcome {
                withdraw_modules,
                ..DispatchOutcome::new(Outcome::InfraFault, Some(class), detail)
            }
        };
        DispatchOutcome {
            compile_ms: result.compile.map(|d| d.as_millis() as u64),
            memory_limit_mb: result.compile.map(|_| memory_limit_mb),
            ..out.with_metrics(result.elapsed, result.peak_rss_kb)
        }
    }
}

#[cfg(target_os = "linux")]
pub(in crate::service) fn closure_cache_path() -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let raw = env::var_os("PM_CLOSURE_CACHE")?;
    let path = PathBuf::from(raw);
    if !is_safe_abs_path(&path) {
        return None;
    }
    let canonical = path.canonicalize().ok()?;
    if canonical != path {
        return None;
    }
    let metadata = path.metadata().ok()?;
    if !metadata.is_dir()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return None;
    }
    Some(path)
}

#[cfg(not(target_os = "linux"))]
pub(in crate::service) fn closure_cache_path() -> Option<PathBuf> {
    None
}
