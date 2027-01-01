use super::protocol::{BaselinePin, ResponseStatus, VerifyRequest};
use super::supervisor::{DispatchResult, SessionKey};
use super::{evaluate_prewarm_response, strip_exact_prewarm_imports, PrewarmPool};
use crate::probe::{insert_frozen_bindings, valid_declaration, Audit};
use crate::probe_classify::{resource_failure_code, TIME_LIMIT};
use crate::{LeanProbe, Limits, ProbeOutcome, SandboxPolicy};
use pm_verifier_domain::ExecutionClass;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::sync::atomic::AtomicBool;

type PrewarmExecution = Result<(ProbeOutcome, Option<u64>), (crate::probe::TimedOut, Option<u64>)>;

impl PrewarmPool {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_execute_targets(
        &self,
        probe: &LeanProbe<'_>,
        limits: Limits,
        cancelled: &AtomicBool,
        expected_version: &str,
        baseline: &crate::TrustedBaseline<'_>,
        audit: Audit<'_>,
        frozen_checks: &[(&str, String)],
        lean_path: Option<&OsStr>,
        sandbox: &SandboxPolicy,
    ) -> Option<PrewarmExecution> {
        let targets = match audit {
            Audit::Strict(names) => names,
            Audit::Template => &[],
        };
        if !probe.lean.is_absolute()
            || probe.memory_mb == 0
            || probe.threads == 0
            || (matches!(audit, Audit::Strict(_)) && targets.is_empty())
            || targets.iter().any(|name| !valid_declaration(name))
        {
            return Some(Ok((
                ProbeOutcome::Failed {
                    class: ExecutionClass::EnvFault,
                    diagnostic: "invalid probe configuration".into(),
                },
                None,
            )));
        }

        // Never downgrade a caller that requested Bubblewrap isolation: keep
        // Bubblewrap requests on the full cold `bwrap` path until PR 2
        // implements verifiable namespace isolation inside the supervisor.
        let readonly_stdin = match sandbox {
            SandboxPolicy::Direct { readonly_stdin } => *readonly_stdin,
            SandboxPolicy::Bubblewrap { .. } => {
                self.runtime.record_cold_fallback();
                return None;
            }
        };

        // Only route through prewarm when the module's header imports match
        // `prewarm_imports` exactly and can be stripped cleanly line-for-line.
        let stripped_source =
            match strip_exact_prewarm_imports(probe.source, &self.config().prewarm_imports) {
                Some(s) => s,
                None => {
                    self.runtime.record_cold_fallback();
                    return None;
                }
            };

        let (mut wrapped, insert_after_line, injected_lines) =
            insert_frozen_bindings(&stripped_source, frozen_checks);
        let semantic = if frozen_checks.is_empty() {
            crate::reflector::Mode::Disabled
        } else {
            crate::reflector::expand(&mut wrapped, targets, probe.source)
        };
        if !frozen_checks.is_empty() {
            wrapped.push_str(
                "section\nset_option linter.unusedVariables false\nset_option linter.deprecated false\n",
            );
            for (idx, (target, _)) in frozen_checks.iter().enumerate() {
                wrapped.push_str(&format!(
                    "example : proofMeshExecutorExpectedType_{idx} := @{target}\n"
                ));
            }
            wrapped.push_str("end\n");
        }
        for name in targets {
            wrapped.push_str("#print axioms ");
            wrapped.push_str(name);
            wrapped.push('\n');
        }
        if matches!(audit, Audit::Template) {
            wrapped.push_str("#check \"ProofMeshBenchmarkLeanStarted\"\n");
        }
        wrapped.push_str("#eval IO.println (\"ProofMeshSelfcheckLean:\" ++ Lean.versionString)\n");

        let lean_path_sha256 = hash_os_str(lean_path);
        let key = SessionKey {
            directory: probe.directory.to_path_buf(),
            lean_toolchain: baseline.lean_toolchain.to_owned(),
            lake_manifest_sha256: baseline.lake_manifest_sha256.to_owned(),
            project_revision: baseline.project_revision.to_owned(),
            lean_path_sha256,
            prewarm_imports: self.config().prewarm_imports.clone(),
        };
        let pin = BaselinePin {
            expected_lean_version: expected_version.to_owned(),
            lean_toolchain: baseline.lean_toolchain.to_owned(),
            lake_manifest_sha256: baseline.lake_manifest_sha256.to_owned(),
            project_revision: baseline.project_revision.to_owned(),
            prewarm_imports: self.config().prewarm_imports.clone(),
        };
        let req = VerifyRequest {
            request_id: 0,
            source: wrapped,
            memory_mb: probe.memory_mb,
            threads: probe.threads,
            timeout_ms: limits.timeout.as_millis().min(u128::from(u64::MAX)) as u64,
            output_bytes: limits.output_bytes,
            readonly_stdin,
        };

        match self.runtime.run_request(
            key,
            probe.directory,
            lean_path,
            &pin,
            req,
            limits.timeout,
            cancelled,
        ) {
            DispatchResult::Cancelled => Some(Ok((
                ProbeOutcome::Failed {
                    class: ExecutionClass::Transport,
                    diagnostic: "probe cancelled".into(),
                },
                None,
            ))),
            DispatchResult::TimedOut => Some(Err((crate::probe::TimedOut, None))),
            DispatchResult::FallbackToCold(reason) => {
                if self.config().fallback_to_cold {
                    None
                } else {
                    Some(Ok((
                        ProbeOutcome::Failed {
                            class: ExecutionClass::EnvFault,
                            diagnostic: reason,
                        },
                        None,
                    )))
                }
            }
            DispatchResult::Response(resp) => {
                let peak_rss = resp.peak_rss_kb;
                if resp.status == ResponseStatus::TimedOut
                    || (resp.status == ResponseStatus::Exited
                        && resource_failure_code(resp.effective_exit_code(), &resp.diagnostic)
                            == Some(TIME_LIMIT))
                {
                    return Some(Err((crate::probe::TimedOut, peak_rss)));
                }
                let outcome = evaluate_prewarm_response(
                    &resp,
                    expected_version,
                    audit,
                    insert_after_line,
                    injected_lines,
                    limits.output_bytes,
                );
                Some(Ok((
                    crate::reflector::settle(outcome, semantic, &resp.diagnostic),
                    peak_rss,
                )))
            }
        }
    }
}

fn hash_os_str(value: Option<&OsStr>) -> String {
    let mut hasher = Sha256::new();
    if let Some(v) = value {
        hasher.update(v.to_string_lossy().as_bytes());
    }
    format!("{:x}", hasher.finalize())
}
