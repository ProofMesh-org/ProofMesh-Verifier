use super::protocol::{ResponseStatus, VerifyResponse};
use crate::probe::{audit_axiom_reports, has_source_error, remap_stdin_lines, Audit};
use crate::probe_classify::{resource_failure_code, MEMORY_LIMIT};
use crate::ProbeOutcome;
use pm_verifier_domain::ExecutionClass;

pub(crate) fn evaluate_prewarm_response(
    resp: &VerifyResponse,
    expected_version: &str,
    audit: Audit<'_>,
    insert_after_line: usize,
    injected_lines: usize,
    output_bytes: usize,
) -> ProbeOutcome {
    let fail = |class, diagnostic| ProbeOutcome::Failed { class, diagnostic };
    let diagnostic = remap_stdin_lines(&resp.diagnostic, insert_after_line, injected_lines);
    let mut version_measurements = diagnostic
        .lines()
        .filter_map(|line| line.strip_prefix("ProofMeshSelfcheckLean:"));
    let first_version = version_measurements.next();
    let duplicate_version = version_measurements.next().is_some();
    let version_matches = first_version == Some(expected_version) && !duplicate_version;

    match resp.status {
        ResponseStatus::Cancelled => fail(ExecutionClass::Transport, "probe cancelled".into()),
        ResponseStatus::TimedOut => fail(
            ExecutionClass::ResourceLimit,
            "probe exceeded its time budget".into(),
        ),
        ResponseStatus::OutputLimit => fail(
            ExecutionClass::ResourceLimit,
            "probe exceeded its diagnostic budget".into(),
        ),
        ResponseStatus::InternalError => fail(
            ExecutionClass::EnvFault,
            if diagnostic.is_empty() {
                "prewarm supervisor internal error".into()
            } else {
                diagnostic
            },
        ),
        ResponseStatus::Exited => {
            let code = resp.effective_exit_code();
            let success = resp.exit_code == Some(0) && resp.signal.is_none();
            if !success {
                if let Some(reason) = resource_failure_code(code, &diagnostic) {
                    return fail(
                        ExecutionClass::ResourceLimit,
                        if diagnostic.is_empty() {
                            reason.into()
                        } else if reason == MEMORY_LIMIT {
                            let mut message = format!("{reason}\n{diagnostic}");
                            let mut end = output_bytes.min(message.len());
                            while !message.is_char_boundary(end) {
                                end -= 1;
                            }
                            message.truncate(end);
                            message
                        } else {
                            diagnostic
                        },
                    );
                }
                let class = if code == Some(1) && has_source_error(&diagnostic) {
                    // In prewarm mode the parent already proved `expected_version`
                    // on handshake, and a source error before `#eval` may prevent
                    // the tail marker from running. If a marker WAS emitted, it
                    // must still match `expected_version` with no duplicates.
                    if first_version.is_some() && !version_matches {
                        return fail(
                            ExecutionClass::EnvFault,
                            "resolved Lean version does not match the pinned verifier baseline"
                                .into(),
                        );
                    }
                    ExecutionClass::LeanDiag
                } else {
                    ExecutionClass::EnvFault
                };
                return fail(
                    class,
                    if diagnostic.is_empty() {
                        match (resp.exit_code, resp.signal) {
                            (_, Some(sig)) => format!("compiler process killed by signal {sig}"),
                            (Some(c), None) => format!("compiler process exited with code {c}"),
                            (None, None) => "compiler process terminated unexpectedly".into(),
                        }
                    } else {
                        diagnostic
                    },
                );
            }

            if !version_matches {
                return fail(
                    ExecutionClass::EnvFault,
                    "resolved Lean version does not match the pinned verifier baseline".into(),
                );
            }
            if has_source_error(&diagnostic) {
                return fail(
                    ExecutionClass::EnvFault,
                    "compiler returned success with source errors".into(),
                );
            }
            if matches!(audit, Audit::Template) {
                let count = diagnostic
                    .lines()
                    .filter(|line| *line == "\"ProofMeshBenchmarkLeanStarted\" : String")
                    .count();
                return if count == 1 {
                    ProbeOutcome::Checked
                } else {
                    fail(
                        ExecutionClass::EnvFault,
                        "missing or ambiguous Lean template evidence".into(),
                    )
                };
            }
            if diagnostic.lines().any(|line| {
                line.contains("declaration uses 'sorry'")
                    || line.contains("declaration uses `sorry`")
            }) {
                return fail(ExecutionClass::LeanDiag, diagnostic);
            }
            let targets = match audit {
                Audit::Strict(names) => names,
                Audit::Template => &[],
            };
            audit_axiom_reports(&diagnostic, targets, true)
        }
    }
}
