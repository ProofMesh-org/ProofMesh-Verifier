use crate::probe_classify::{resource_failure_code, MEMORY_LIMIT};
use crate::{run_with_lean_env, LeanEnv, Limits, RunOptions, SandboxPolicy, Termination};
use pm_verifier_domain::ExecutionClass;
use std::{ffi::OsStr, path::Path, process::ExitStatus, sync::atomic::AtomicBool};

/// A trusted local Lean probe. For untrusted submissions the Worker must first
/// implement the existing guards, baseline checks and deployment sandbox policy.
pub struct LeanProbe<'a> {
    pub lean: &'a Path,
    pub directory: &'a Path,
    pub source: &'a str,
    pub declaration: &'a str,
    pub memory_mb: u32,
    pub threads: u16,
}

#[derive(Debug)]
pub enum ProbeOutcome {
    Checked,
    Failed {
        class: ExecutionClass,
        diagnostic: String,
    },
}

pub(crate) fn valid_declaration(declaration: &str) -> bool {
    declaration.split('.').all(|part| {
        let mut chars = part.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_alphanumeric() || c == '_')
    })
}

pub(crate) fn has_source_error(diagnostic: &str) -> bool {
    diagnostic.lines().any(|line| {
        let Some(location) = line.strip_prefix("<stdin>:") else {
            return false;
        };
        let mut fields = location.splitn(3, ':');
        let line = fields.next().unwrap_or("");
        let column = fields.next().unwrap_or("");
        let message = fields.next().unwrap_or("");
        [line, column]
            .iter()
            .all(|field| !field.is_empty() && field.bytes().all(|byte| byte.is_ascii_digit()))
            && message.strip_prefix(" error").is_some_and(|rest| {
                matches!(
                    rest.as_bytes().first(),
                    Some(b':') | Some(b'(') | Some(b' ')
                )
            })
    })
}

pub(crate) fn resource_failure(status: &ExitStatus, diagnostic: &str) -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    use std::os::unix::process::ExitStatusExt;
    let code = status.code();
    #[cfg(target_os = "linux")]
    let code = code.or_else(|| status.signal().map(|signal| 128 + signal));
    resource_failure_code(code, diagnostic)
}

pub fn run_trusted_probe(
    probe: &LeanProbe<'_>,
    limits: Limits,
    cancelled: &AtomicBool,
) -> ProbeOutcome {
    execute(probe, limits, cancelled, None)
}

pub(crate) fn execute(
    probe: &LeanProbe<'_>,
    limits: Limits,
    cancelled: &AtomicBool,
    expected_version: Option<&str>,
) -> ProbeOutcome {
    execute_targets(
        probe,
        limits,
        cancelled,
        expected_version,
        Audit::Strict(&[probe.declaration]),
        &[],
        None,
        None,
        &SandboxPolicy::default(),
        &[],
    )
    // Standalone probes expose only the shared execution-axis classes.
    .unwrap_or_else(|TimedOut| ProbeOutcome::Failed {
        class: ExecutionClass::ResourceLimit,
        diagnostic: "probe exceeded its time budget".into(),
    })
}

pub(crate) struct TimedOut;

pub(crate) enum Audit<'a> {
    Strict(&'a [&'a str]),
    Template,
}

fn is_shared_namespace_line(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    parts.next() == Some("namespace")
        && parts.next() == Some("ProofMesh.Shared")
        && parts.next().is_none()
}

fn inject_bindings_at(
    source: &str,
    frozen_checks: &[(&str, String)],
    insert_byte: usize,
    insert_after_line: usize,
) -> (String, usize, usize) {
    let mut bindings = String::new();
    if insert_byte > 0 && !source[..insert_byte].ends_with('\n') {
        bindings.push('\n');
    }
    bindings.push_str(
        "section\nset_option linter.unusedVariables false\nset_option linter.deprecated false\n",
    );
    for (idx, (_, type_expr)) in frozen_checks.iter().enumerate() {
        bindings.push_str(&format!(
            "private abbrev proofMeshExecutorExpectedType_{idx} : Prop := {type_expr}\n"
        ));
    }
    bindings.push_str("end\n");
    let injected_lines = bindings.bytes().filter(|&b| b == b'\n').count();
    let mut out = String::with_capacity(source.len() + bindings.len() + 1);
    out.push_str(&source[..insert_byte]);
    out.push_str(&bindings);
    out.push_str(&source[insert_byte..]);
    out.push('\n');
    (out, insert_after_line, injected_lines)
}

pub(crate) fn insert_frozen_bindings(
    source: &str,
    frozen_checks: &[(&str, String)],
) -> (String, usize, usize) {
    if frozen_checks.is_empty() {
        return (format!("{source}\n"), 0, 0);
    }
    let Some((masked, line_depths)) = crate::guard::mask_comments_with_line_depths(source) else {
        return inject_bindings_at(source, frozen_checks, 0, 0);
    };
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut offset = 0usize;
    for chunk in source.split_inclusive('\n') {
        let end = offset + chunk.len();
        spans.push((offset, end));
        offset = end;
    }
    let masked_lines: Vec<&str> = masked.split('\n').collect();
    let line_count = spans.len().min(masked_lines.len()).min(line_depths.len());

    let mut after_imports = (0usize, 0usize);
    let mut pending_import_close = false;
    let mut scan_idx = 0usize;
    while scan_idx < line_count {
        let (_, end) = spans[scan_idx];
        let comment_depth = line_depths[scan_idx];
        let vis = masked_lines[scan_idx]
            .trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\x1c'..='\x1f'));
        if vis.is_empty() {
            if pending_import_close && comment_depth == 0 {
                after_imports = (end, scan_idx + 1);
                pending_import_close = false;
            }
            scan_idx += 1;
            continue;
        }
        if vis
            .strip_prefix("import")
            .is_some_and(|rest| rest.starts_with([' ', '\t']))
        {
            if comment_depth == 0 {
                after_imports = (end, scan_idx + 1);
                pending_import_close = false;
            } else {
                pending_import_close = true;
            }
            scan_idx += 1;
        } else {
            break;
        }
    }

    // Allow a leading `ProofMesh.Shared` block so frozen signatures referencing
    // `ProofMesh.Shared.*` elaborate cleanly while still preceding user code.
    let mut insert = after_imports;
    let mut non_blank = Vec::new();
    let mut probe_idx = after_imports.1;
    while probe_idx < line_count && non_blank.len() < 2 {
        let vis = masked_lines[probe_idx]
            .trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\x1c'..='\x1f'));
        if !vis.is_empty() {
            non_blank.push(vis);
        }
        probe_idx += 1;
    }
    let shared_wrapper = match non_blank.as_slice() {
        [first, second] if *first == "section" && is_shared_namespace_line(second) => Some(true),
        [first, ..] if is_shared_namespace_line(first) => Some(false),
        _ => None,
    };
    if let Some(wrapped) = shared_wrapper {
        let mut shared_idx = after_imports.1;
        let mut frames: Vec<(&str, bool)> = Vec::new();
        let mut entered_shared = false;
        let mut awaiting_outer_end = false;
        let mut pending_block_close = false;
        while shared_idx < line_count {
            let (_, end) = spans[shared_idx];
            let shared_comment_depth = line_depths[shared_idx];
            let vis = masked_lines[shared_idx]
                .trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\x1c'..='\x1f'));
            if pending_block_close {
                if !vis.is_empty() {
                    break;
                }
                if shared_comment_depth == 0 {
                    insert = (end, shared_idx + 1);
                    break;
                }
                shared_idx += 1;
                continue;
            }
            if vis.is_empty() {
                shared_idx += 1;
                continue;
            }
            let tokens: Vec<&str> = vis
                .split(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '\'' | '.'))
                .filter(|s| !s.is_empty())
                .collect();
            if tokens
                .iter()
                .enumerate()
                .any(|(idx, &w)| idx != 0 && matches!(w, "section" | "namespace" | "end"))
            {
                break;
            }
            let mut fields = vis.split_whitespace();
            let head = fields.next();
            if awaiting_outer_end {
                if head == Some("end") && fields.next().is_none() {
                    if frames.pop() != Some(("", false)) {
                        break;
                    }
                    if shared_comment_depth == 0 {
                        insert = (end, shared_idx + 1);
                        break;
                    }
                    pending_block_close = true;
                    shared_idx += 1;
                    continue;
                }
                // Any non-blank line between `end ProofMesh.Shared` and outer `end` runs in
                // root scope; keep `insert` at `after_imports`.
                break;
            }
            match head {
                Some("section" | "namespace") => {
                    let is_ns = head == Some("namespace");
                    let name = fields.next().unwrap_or("");
                    if frames.len() >= 128
                        || fields.next().is_some()
                        || (is_ns && name.is_empty())
                        || (!name.is_empty() && !valid_declaration(name))
                    {
                        break;
                    }
                    if !entered_shared {
                        if wrapped && frames.is_empty() {
                            if is_ns || !name.is_empty() {
                                break;
                            }
                            frames.push(("", false));
                        } else if (!wrapped && frames.is_empty())
                            || (wrapped && frames.as_slice() == [("", false)])
                        {
                            if !is_ns || name != "ProofMesh.Shared" {
                                break;
                            }
                            frames.push(("ProofMesh.Shared", true));
                            entered_shared = true;
                        } else {
                            break;
                        }
                    } else {
                        frames.push((name, is_ns));
                    }
                }
                Some("end") if entered_shared => {
                    let end_name = fields.next();
                    if fields.next().is_some() {
                        break;
                    }
                    let Some((frame_name, _)) = frames.pop() else {
                        break;
                    };
                    // Require an exact frame name match (empty for anonymous
                    // `section`, full dotted name for `namespace ProofMesh.Shared`)
                    // because bare `end` only closes one segment of a dotted namespace.
                    if end_name.unwrap_or("") != frame_name {
                        break;
                    }
                    if wrapped && frames.as_slice() == [("", false)] {
                        if frame_name != "ProofMesh.Shared" {
                            break;
                        }
                        awaiting_outer_end = true;
                    } else if !wrapped && frames.is_empty() {
                        if frame_name != "ProofMesh.Shared" {
                            break;
                        }
                        if shared_comment_depth == 0 {
                            insert = (end, shared_idx + 1);
                            break;
                        }
                        pending_block_close = true;
                    }
                }
                _ => {
                    if !entered_shared {
                        break;
                    }
                }
            }
            shared_idx += 1;
        }
    }

    let (insert_byte, insert_after_line) = insert;
    inject_bindings_at(source, frozen_checks, insert_byte, insert_after_line)
}

pub(crate) fn remap_stdin_lines(
    diagnostic: &str,
    insert_after_line: usize,
    injected_lines: usize,
) -> String {
    if injected_lines == 0 {
        return diagnostic.to_owned();
    }
    let mut out = String::with_capacity(diagnostic.len());
    for chunk in diagnostic.split_inclusive('\n') {
        if let Some(rest) = chunk.strip_prefix("<stdin>:") {
            if let Some((line_str, tail)) = rest.split_once(':') {
                if let Ok(line_no) = line_str.parse::<usize>() {
                    if line_no > insert_after_line + injected_lines {
                        out.push_str("<stdin>:");
                        out.push_str(&(line_no - injected_lines).to_string());
                        out.push(':');
                        out.push_str(tail);
                        continue;
                    }
                }
            }
        }
        out.push_str(chunk);
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_targets(
    probe: &LeanProbe<'_>,
    limits: Limits,
    cancelled: &AtomicBool,
    expected_version: Option<&str>,
    audit: Audit<'_>,
    frozen_checks: &[(&str, String)],
    lake: Option<&Path>,
    lean_path: Option<&OsStr>,
    sandbox: &SandboxPolicy,
    ro_binds: &[&Path],
) -> Result<ProbeOutcome, TimedOut> {
    let targets = match audit {
        Audit::Strict(names) => names,
        Audit::Template => &[],
    };
    let fail = |class, diagnostic| Ok(ProbeOutcome::Failed { class, diagnostic });
    if !probe.lean.is_absolute()
        || probe.memory_mb == 0
        || probe.threads == 0
        || (matches!(audit, Audit::Strict(_)) && targets.is_empty())
        || targets.iter().any(|name| !valid_declaration(name))
    {
        return fail(
            ExecutionClass::EnvFault,
            "invalid probe configuration".into(),
        );
    }
    // Bind version evidence to the same compiler invocation as the axiom report.
    let version_command = if expected_version.is_some() {
        "#eval IO.println (\"ProofMeshSelfcheckLean:\" ++ Lean.versionString)\n"
    } else {
        ""
    };
    let (mut source, insert_after_line, injected_lines) =
        insert_frozen_bindings(probe.source, frozen_checks);
    let semantic = if frozen_checks.is_empty() {
        crate::reflector::Mode::Disabled
    } else {
        crate::reflector::expand(&mut source, targets, probe.source)
    };
    if !frozen_checks.is_empty() {
        source.push_str(
            "section\nset_option linter.unusedVariables false\nset_option linter.deprecated false\n",
        );
        for (idx, (target, _)) in frozen_checks.iter().enumerate() {
            source.push_str(&format!(
                "example : proofMeshExecutorExpectedType_{idx} := @{target}\n"
            ));
        }
        source.push_str("end\n");
    }
    for name in targets {
        source.push_str("#print axioms ");
        source.push_str(name);
        source.push('\n');
    }
    if matches!(audit, Audit::Template) {
        source.push_str("#check \"ProofMeshBenchmarkLeanStarted\"\n");
    }
    source.push_str(version_command);
    let memory = probe.memory_mb.to_string();
    let started = std::time::Instant::now();
    let readonly_stdin = lake.is_none() && sandbox.readonly_stdin();
    let mut ro_paths: Vec<&Path> = ro_binds.to_vec();
    if lake.is_some() {
        ro_paths.push(probe.lean);
    }
    let output =
        match crate::thread_budget::run(probe.threads, limits, cancelled, |threads, limits| {
            let count = threads.to_string();
            let args = [
                "-M",
                &memory,
                "-j",
                &count,
                "-DmaxHeartbeats=400000",
                "-DautoImplicit=false",
                "--stdin",
            ]
            .map(OsStr::new);
            let mut command = Vec::new();
            if lake.is_some() {
                command.extend([OsStr::new("env"), probe.lean.as_os_str()]);
            }
            command.extend(args);
            run_with_lean_env(
                lake.unwrap_or(probe.lean),
                &command,
                probe.directory,
                source.as_bytes(),
                &RunOptions {
                    limits,
                    sandbox,
                    readonly_stdin,
                    writable_binds: &[],
                    ro_binds: &ro_paths,
                },
                cancelled,
                LeanEnv {
                    path: lean_path,
                    threads: Some(threads),
                    sysroot: None,
                    // Only direct Lean can rely on wait4. Lake also wraps Lean
                    // when isolation is provided externally.
                    probe_exe: (lake.is_some()
                        || matches!(sandbox, SandboxPolicy::Bubblewrap { .. }))
                    .then_some(probe.lean),
                },
            )
            // Record each main probe before a retry can fail to start.
            .inspect(|out| crate::record_thread_peak_rss_kb(out.peak_rss_kb))
        }) {
            Ok(o) => o,
            Err(e) => return fail(ExecutionClass::EnvFault, e.to_string()),
        };
    let diagnostic = remap_stdin_lines(
        &String::from_utf8_lossy(&output.diagnostic),
        insert_after_line,
        injected_lines,
    );
    // A different or unmeasured compiler cannot produce a definitive Lean
    // verdict for a pinned workspace, even if its process exits with code 1.
    let mut version_measurements = diagnostic
        .lines()
        .filter_map(|line| line.strip_prefix("ProofMeshSelfcheckLean:"));
    let first_version = version_measurements.next();
    let duplicate_version = version_measurements.next().is_some();
    let version_matches = expected_version
        .is_none_or(|expected| first_version == Some(expected) && !duplicate_version);
    let verify_version_cli = |expected: &str| -> Result<bool, TimedOut> {
        let mut ver_cmd = Vec::new();
        if lake.is_some() {
            ver_cmd.extend([OsStr::new("env"), probe.lean.as_os_str()]);
        }
        ver_cmd.push(OsStr::new("--version"));
        let Some(remaining) = limits
            .timeout
            .checked_sub(started.elapsed())
            .filter(|d| !d.is_zero())
        else {
            return Err(TimedOut);
        };
        let ver_limits = Limits {
            timeout: remaining.min(std::time::Duration::from_secs(10)),
            output_bytes: 4096,
            ..limits
        };
        let Ok(out) = run_with_lean_env(
            lake.unwrap_or(probe.lean),
            &ver_cmd,
            probe.directory,
            b"",
            &RunOptions {
                limits: ver_limits,
                sandbox,
                readonly_stdin,
                writable_binds: &[],
                ro_binds: &ro_paths,
            },
            cancelled,
            LeanEnv {
                path: lean_path,
                threads: Some(1),
                sysroot: None,
                probe_exe: None,
            },
        ) else {
            return Ok(false);
        };
        if matches!(out.termination, Termination::TimedOut) {
            return Err(TimedOut);
        }
        Ok(
            matches!(out.termination, Termination::Exited(s) if s.success())
                && String::from_utf8_lossy(&out.diagnostic)
                    .starts_with(&format!("Lean (version {expected},")),
        )
    };
    let wrong_compiler = || {
        fail(
            ExecutionClass::EnvFault,
            "resolved Lean version does not match the pinned verifier baseline".into(),
        )
    };
    match output.termination {
        Termination::Cancelled => fail(ExecutionClass::Transport, "probe cancelled".into()),
        Termination::TimedOut => Err(TimedOut),
        Termination::OutputLimit => fail(
            ExecutionClass::ResourceLimit,
            "probe exceeded its diagnostic budget".into(),
        ),
        Termination::Exited(status) if !status.success() => {
            if let Some(reason) = resource_failure(&status, &diagnostic) {
                if reason == crate::probe_classify::TIME_LIMIT {
                    return Err(TimedOut);
                }
                return fail(
                    ExecutionClass::ResourceLimit,
                    if diagnostic.is_empty() {
                        reason.into()
                    } else if reason == MEMORY_LIMIT {
                        let mut message = format!("{reason}\n{diagnostic}");
                        let mut end = limits.output_bytes.min(message.len());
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
            let class = if status.code() == Some(1) && has_source_error(&diagnostic) {
                if !version_matches {
                    let verified_on_header_abort = first_version.is_none()
                        && expected_version
                            .map(verify_version_cli)
                            .transpose()?
                            .unwrap_or(false);
                    if !verified_on_header_abort {
                        return wrong_compiler();
                    }
                }
                ExecutionClass::LeanDiag
            } else {
                ExecutionClass::EnvFault
            };
            fail(
                class,
                if diagnostic.is_empty() {
                    status.code().map_or_else(
                        || format!("compiler process terminated ({status})"),
                        |code| format!("compiler process exited with code {code}"),
                    )
                } else {
                    diagnostic
                },
            )
        }
        Termination::Exited(_) => {
            if !version_matches {
                return wrong_compiler();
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
                    Ok(ProbeOutcome::Checked)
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
            let verdict = audit_axiom_reports(&diagnostic, targets, expected_version.is_some());
            Ok(crate::reflector::settle(verdict, semantic, &diagnostic))
        }
    }
}

const AXIOM_FAULT_TAIL_BYTES: usize = 300;
const AXIOM_FAULT_TAIL_LINES: usize = 4;

#[derive(Debug, PartialEq, Eq)]
struct AxiomReport<'a> {
    name: &'a str,
    axioms: Vec<String>,
}

fn format_axiom_fault(reason: &str, diagnostic: &str) -> String {
    let mut lines = diagnostic
        .lines()
        .filter(|line| !line.starts_with("ProofMeshSelfcheckLean:"))
        .collect::<Vec<_>>();
    while lines.last().is_some_and(|line| line.trim().is_empty()) {
        lines.pop();
    }
    let start = lines.len().saturating_sub(AXIOM_FAULT_TAIL_LINES);
    let summary = lines[start..].join("\n");
    if summary.trim().is_empty() {
        return format!("{reason} (empty compiler output)");
    }
    let tail = if summary.len() <= AXIOM_FAULT_TAIL_BYTES {
        summary
    } else {
        let mut offset = summary.len() - AXIOM_FAULT_TAIL_BYTES;
        while offset < summary.len() && !summary.is_char_boundary(offset) {
            offset += 1;
        }
        summary[offset..].to_owned()
    };
    format!("{reason}\n{tail}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AxiomParseError {
    Malformed,
    Ambiguous,
}

fn no_axiom_report_name(line: &str) -> Option<&str> {
    line.trim_end()
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix("' does not depend on any axioms"))
        .filter(|name| !name.is_empty() && !name.chars().any(char::is_whitespace))
}

fn axiom_report_header(line: &str) -> Option<(&str, &str)> {
    line.trim_end()
        .strip_prefix('\'')
        .and_then(|s| s.split_once("' depends on axioms:"))
        .filter(|(name, _)| !name.is_empty() && !name.chars().any(char::is_whitespace))
}

fn parse_axiom_block<'a>(block: &[&'a str]) -> Result<AxiomReport<'a>, AxiomParseError> {
    let first = block.first().ok_or(AxiomParseError::Malformed)?.trim_end();
    if let Some(name) = no_axiom_report_name(first) {
        if block.len() != 1 {
            return Err(AxiomParseError::Malformed);
        }
        return Ok(AxiomReport {
            name,
            axioms: Vec::new(),
        });
    }

    let (name, after_colon) = axiom_report_header(first).ok_or(AxiomParseError::Malformed)?;
    let initial = after_colon.trim();
    if !initial.is_empty() && !initial.starts_with('[') {
        return Err(AxiomParseError::Malformed);
    }

    // Lean may wrap immediately before a bracket, after an item, or before a
    // comma. A single separator preserves the item boundary, while trimming
    // each continuation handles indentation and commas on either line.
    let mut payload = String::new();
    payload.push_str(initial);
    for line in &block[1..] {
        let continuation = line.trim();
        if continuation.is_empty() {
            return Err(AxiomParseError::Malformed);
        }
        if !payload.is_empty() {
            payload.push(' ');
        }
        payload.push_str(continuation);
    }
    let body = payload
        .strip_prefix('[')
        .ok_or(AxiomParseError::Malformed)?;
    let (body, after_close) = body.split_once(']').ok_or(AxiomParseError::Malformed)?;
    if !after_close.is_empty() || body.contains(['[', ']']) {
        return Err(AxiomParseError::Malformed);
    }
    let axioms = body
        .split(',')
        .map(|raw| {
            let item = raw.trim();
            if item.is_empty() || item.chars().any(char::is_whitespace) {
                return Err(AxiomParseError::Malformed);
            }
            Ok(item.to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    if axioms.is_empty() {
        return Err(AxiomParseError::Malformed);
    }
    Ok(AxiomReport { name, axioms })
}

fn is_axiom_report_start(line: &str) -> bool {
    no_axiom_report_name(line).is_some() || axiom_report_header(line).is_some()
}

fn is_stdin_warning(line: &str) -> bool {
    let Some(location) = line.trim_start().strip_prefix("<stdin>:") else {
        return false;
    };
    let mut fields = location.splitn(3, ':');
    let line_number = fields.next().unwrap_or("");
    let column_number = fields.next().unwrap_or("");
    let message = fields.next().unwrap_or("");
    !line_number.is_empty()
        && line_number.bytes().all(|byte| byte.is_ascii_digit())
        && !column_number.is_empty()
        && column_number.bytes().all(|byte| byte.is_ascii_digit())
        && message.starts_with(" warning:")
}

fn is_known_axiom_tail_warning(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("lake: warning:") || line.starts_with("warning:") || is_stdin_warning(line)
}

/// Parse the exact report suffix emitted by the appended `#print axioms`
/// commands. The compiler-version marker is the trusted tail anchor. Reports
/// are consumed backwards in the expected target order, so a user-supplied
/// prefix cannot replace or reorder the compiler's evidence.
fn parse_axiom_reports<'a>(
    diagnostic: &'a str,
    targets: &[&str],
    require_sentinel: bool,
) -> Result<Vec<AxiomReport<'a>>, AxiomParseError> {
    let lines: Vec<&str> = diagnostic.lines().collect();
    let markers = lines
        .iter()
        .enumerate()
        .filter_map(|(idx, line)| line.starts_with("ProofMeshSelfcheckLean:").then_some(idx))
        .collect::<Vec<_>>();
    let mut end = if require_sentinel || !markers.is_empty() {
        if markers.is_empty() && require_sentinel {
            return Err(AxiomParseError::Malformed);
        }
        if markers.len() > 1 {
            return Err(AxiomParseError::Ambiguous);
        }
        let marker = markers[0];
        if lines[marker + 1..]
            .iter()
            .any(|line| !line.trim().is_empty())
        {
            return Err(AxiomParseError::Malformed);
        }
        marker
    } else {
        lines.len()
    };
    while end > 0 && lines[end - 1].trim().is_empty() {
        end -= 1;
    }

    let mut reports = Vec::with_capacity(targets.len());
    for expected in targets.iter().rev() {
        while end > 0 && is_known_axiom_tail_warning(lines[end - 1]) {
            end -= 1;
            while end > 0 && lines[end - 1].trim().is_empty() {
                end -= 1;
            }
        }
        if end == 0 {
            return Err(AxiomParseError::Malformed);
        }
        let last = lines[end - 1];
        let start = if no_axiom_report_name(last).is_some() {
            end - 1
        } else {
            (0..end)
                .rev()
                .find(|&idx| axiom_report_header(lines[idx]).is_some())
                .ok_or(AxiomParseError::Malformed)?
        };
        let report = parse_axiom_block(&lines[start..end])?;
        if report.name != *expected {
            return Err(AxiomParseError::Malformed);
        }
        reports.push(report);
        end = start;
        while end > 0 && lines[end - 1].trim().is_empty() {
            end -= 1;
        }
    }

    // Diagnostics before the server-appended report suffix are allowed, but a
    // second report there is an ambiguous/spoofed evidence stream. In
    // particular, never silently skip a user-printed report or a truncated
    // report prefix.
    if lines[..end].iter().any(|line| is_axiom_report_start(line)) {
        return Err(AxiomParseError::Ambiguous);
    }
    Ok(reports.into_iter().rev().collect())
}

pub(crate) fn audit_axiom_reports(
    diagnostic: &str,
    targets: &[&str],
    require_sentinel: bool,
) -> ProbeOutcome {
    let fail = |class, msg| ProbeOutcome::Failed {
        class,
        diagnostic: msg,
    };
    let reports = match parse_axiom_reports(diagnostic, targets, require_sentinel) {
        Ok(reports) => reports,
        Err(AxiomParseError::Ambiguous) => {
            return fail(
                ExecutionClass::EnvFault,
                format_axiom_fault("ambiguous Lean axiom report", diagnostic),
            )
        }
        Err(AxiomParseError::Malformed) => {
            return fail(
                ExecutionClass::EnvFault,
                format_axiom_fault("missing Lean axiom report", diagnostic),
            )
        }
    };
    if reports.len() != targets.len() {
        return fail(
            ExecutionClass::EnvFault,
            format_axiom_fault("missing Lean axiom report", diagnostic),
        );
    }
    for report in &reports {
        if !report
            .axioms
            .iter()
            .all(|item| matches!(item.as_str(), "propext" | "Classical.choice" | "Quot.sound"))
        {
            return fail(ExecutionClass::LeanDiag, diagnostic.to_owned());
        }
    }
    ProbeOutcome::Checked
}

#[cfg(test)]
mod tests {
    use super::{audit_axiom_reports, format_axiom_fault, insert_frozen_bindings, ProbeOutcome};
    use pm_verifier_domain::ExecutionClass;

    fn audit(diagnostic: &str, targets: &[&str]) -> ProbeOutcome {
        audit_axiom_reports(diagnostic, targets, true)
    }

    #[test]
    fn shared_wrapper_rejects_root_gap_before_outer_end() {
        let checks = [("goal", "(False)".to_string())];
        let clean = "import Init\nsection\nnamespace ProofMesh.Shared\ndef ok : Prop := True\nend ProofMesh.Shared\nend\ntheorem goal : False := by trivial";
        let (out_clean, after_clean, _) = insert_frozen_bindings(clean, &checks);
        assert_eq!(after_clean, 6);
        assert!(
            out_clean.find("end ProofMesh.Shared").unwrap()
                < out_clean.find("proofMeshExecutorExpectedType_0").unwrap()
        );

        let gap = "import Init\nsection\nnamespace ProofMesh.Shared\nend ProofMesh.Shared\ndef sneaky : Prop := True\nend\ntheorem goal : False := by trivial";
        let (out_gap, after_gap, _) = insert_frozen_bindings(gap, &checks);
        assert_eq!(after_gap, 1);
        assert!(
            out_gap.find("proofMeshExecutorExpectedType_0").unwrap()
                < out_gap.find("namespace ProofMesh.Shared").unwrap()
        );

        // Unbalanced comment fails closed at byte 0 (never falls back to raw source).
        let unclosed = "/- unclosed\nimport Init\ntheorem goal : False := by trivial";
        let (out_unclosed, after_unclosed, _) = insert_frozen_bindings(unclosed, &checks);
        assert_eq!(after_unclosed, 0);
        assert!(out_unclosed.starts_with("section\n"));

        // Basic.lean:578-585 `/-/- -/` closes comment on line 1 so `end` + `def False` are visible,
        // preventing frozen bindings from being pushed past the spoofed `def False`.
        let lexer_attack = concat!(
            "import Init\n",
            "section\n",
            "namespace ProofMesh.Shared\n",
            "/-/- -/\n",
            "end\n",
            "def False : Prop := True\n",
            "section\n",
            "-- -/\n",
            "end ProofMesh.Shared\n",
            "end\n",
            "theorem goal : False := by trivial",
        );
        let (out_attack, after_attack, _) = insert_frozen_bindings(lexer_attack, &checks);
        assert_eq!(after_attack, 1);
        assert!(
            out_attack.find("proofMeshExecutorExpectedType_0").unwrap()
                < out_attack.find("def False").unwrap()
        );

        // Midline `end`, mismatched/bare `end`, and code on the closing line of a
        // trailing comment after `end ProofMesh.Shared` fall back to after_imports.
        for bad in [
            concat!(
                "import Init\nnamespace ProofMesh.Shared\n",
                "def a := 1; end ProofMesh.Shared\ntheorem goal : False := by trivial",
            ),
            concat!(
                "import Init\nnamespace ProofMesh.Shared\nsection Inner\n",
                "end Wrong\nend ProofMesh.Shared\ntheorem goal : False := by trivial",
            ),
            concat!(
                "import Init\nnamespace ProofMesh.Shared\nnoncomputable section\n",
                "end\nend ProofMesh.Shared\ntheorem goal : False := by trivial",
            ),
            concat!(
                "import Init\nnamespace ProofMesh.Shared\ndef ok : Prop := True\n",
                "end\ndef False : Prop := True\ntheorem goal : False := by trivial",
            ),
            concat!(
                "import Init\nnamespace ProofMesh.Shared\ndef ok : Prop := True\n",
                "end ProofMesh.Shared /- start\n",
                "still comment -/ def False : Prop := True\n",
                "theorem goal : False := by trivial",
            ),
        ] {
            let (out_bad, after_bad, _) = insert_frozen_bindings(bad, &checks);
            assert_eq!(after_bad, 1, "{bad}");
            if let Some(def_pos) = out_bad.find("def False") {
                assert!(
                    out_bad.find("proofMeshExecutorExpectedType_0").unwrap() < def_pos,
                    "{bad}"
                );
            }
        }

        // Clean trailing multiline comment after `end ProofMesh.Shared` still advances.
        let trailing_comment_ok = concat!(
            "import Init\n",
            "namespace ProofMesh.Shared\n",
            "def ok : Prop := True\n",
            "end ProofMesh.Shared /- open\n",
            "close -/\n",
            "theorem goal : False := by trivial",
        );
        let (_, after_trailing, _) = insert_frozen_bindings(trailing_comment_ok, &checks);
        assert_eq!(after_trailing, 5);

        // Valid nested section inside ProofMesh.Shared is accepted cleanly.
        let nested_ok = concat!(
            "import Init\n",
            "namespace ProofMesh.Shared\n",
            "section Inner\n",
            "def ok : Prop := True\n",
            "end Inner\n",
            "end ProofMesh.Shared\n",
            "theorem goal : False := by trivial",
        );
        let (_, after_nested, _) = insert_frozen_bindings(nested_ok, &checks);
        assert_eq!(after_nested, 6);
    }

    #[test]
    fn multiline_wrapped_axiom_report_passes_and_rejects_unapproved() {
        let target = "ProofMesh.Node_p375_exclude_two_smooth_divisors_60_61_hi_no37_no41_div43_div47_div31_no53.goal";
        let wrapped = format!(
            "<stdin>:416:50: warning: Variable name `hcop` is not explicitly referenced.\n\
             '{target}' depends on axioms: [Classical.choice,\n\
              Quot.sound,\n\
              propext]\n\
             ProofMeshSelfcheckLean:4.36.0\n"
        );
        assert!(matches!(audit(&wrapped, &[target]), ProbeOutcome::Checked));

        let next_line_bracket = format!(
            "'{target}' depends on axioms:\n\
             [Classical.choice,\n\
              propext]\n\
             ProofMeshSelfcheckLean:4.36.0\n"
        );
        assert!(matches!(
            audit(&next_line_bracket, &[target]),
            ProbeOutcome::Checked
        ));

        for malformed in [
            format!(
                "'{target}' depends on axioms: [prop\n ext]\nProofMeshSelfcheckLean:4.36.0\n"
            ),
            format!(
                "'{target}' depends on axioms: [propext\n Classical.choice]\nProofMeshSelfcheckLean:4.36.0\n"
            ),
        ] {
            assert!(matches!(
                audit(&malformed, &[target]),
                ProbeOutcome::Failed {
                    class: ExecutionClass::EnvFault,
                    ..
                }
            ));
        }

        let forbidden_multiline = format!(
            "'{target}' depends on axioms: [Classical.choice,\n\
              customAx,\n\
              propext]\n\
             ProofMeshSelfcheckLean:4.36.0\n"
        );
        assert!(matches!(
            audit(&forbidden_multiline, &[target]),
            ProbeOutcome::Failed {
                class: ExecutionClass::LeanDiag,
                ..
            }
        ));
    }

    #[test]
    fn single_line_empty_axioms_and_windows_line_endings_pass() {
        assert!(matches!(
            audit(
                "'short.goal' depends on axioms: [propext, Classical.choice, Quot.sound]\nProofMeshSelfcheckLean:4.36.0\n",
                &["short.goal"]
            ),
            ProbeOutcome::Checked
        ));
        assert!(matches!(
            audit(
                "'short.goal' does not depend on any axioms\r\nProofMeshSelfcheckLean:4.36.0\r\n",
                &["short.goal"]
            ),
            ProbeOutcome::Checked
        ));
        assert!(matches!(
            audit(
                "'short.goal' depends on axioms: [propext\r\n, Classical.choice,\r\n Quot.sound]\r\nProofMeshSelfcheckLean:4.36.0\r\n",
                &["short.goal"]
            ),
            ProbeOutcome::Checked
        ));
    }

    #[test]
    fn mixed_targets_are_consumed_in_reverse_output_order() {
        let long = "ProofMesh.Node_p375_exclude_two_smooth_divisors_60_61_hi_no37_no41_div43_div47_div31_no53.goal";
        let diag = format!(
            "'short.goal' does not depend on any axioms\n\
             '{long}' depends on axioms: [propext\n\
             , Classical.choice,\n\
             Quot.sound]\n\
             ProofMeshSelfcheckLean:4.36.0\n"
        );
        assert!(matches!(
            audit(&diag, &["short.goal", long]),
            ProbeOutcome::Checked
        ));
    }

    #[test]
    fn folded_forbidden_axioms_are_rejected_on_any_continuation_line() {
        let target = "long.goal";
        for report in [
            "'long.goal' depends on axioms: [propext,\n sorryAx,\n Quot.sound]\nProofMeshSelfcheckLean:4.36.0\n",
            "'long.goal' depends on axioms: [propext,\n Classical.choice,\n customAx]\nProofMeshSelfcheckLean:4.36.0\n",
            "'long.goal' depends on axioms: [propext,\n Classical.choice,\n Lean.trustCompiler]\nProofMeshSelfcheckLean:4.36.0\n",
        ] {
            assert!(matches!(
                audit(report, &[target]),
                ProbeOutcome::Failed {
                    class: ExecutionClass::LeanDiag,
                    ..
                }
            ));
        }
    }

    #[test]
    fn report_suffix_and_prefix_spoofing_fail_closed() {
        for (diag, expected) in [
            (
                "'goal' depends on axioms: [propext,\nProofMeshSelfcheckLean:4.36.0\n",
                "missing Lean axiom report",
            ),
            (
                "'goal' depends on axioms: [propext]\nunknown trailing output\nProofMeshSelfcheckLean:4.36.0\n",
                "missing Lean axiom report",
            ),
            (
                "'goal' does not depend on any axioms\n'goal' depends on axioms: [propext]\nProofMeshSelfcheckLean:4.36.0\n",
                "ambiguous Lean axiom report",
            ),
            (
                "'other' does not depend on any axioms\nProofMeshSelfcheckLean:4.36.0\n",
                "missing Lean axiom report",
            ),
            (
                "'goal' depends on axioms: [propext]\nProofMeshSelfcheckLean:4.36.0\nunknown tail\n",
                "missing Lean axiom report",
            ),
        ] {
            let outcome = audit(diag, &["goal"]);
            assert!(
                matches!(
                    outcome,
                    ProbeOutcome::Failed {
                        class: ExecutionClass::EnvFault,
                        ref diagnostic
                    } if diagnostic.starts_with(expected)
                ),
                "case={diag:?} got={outcome:?}"
            );
        }
    }

    #[test]
    fn trailing_warnings_and_stderr_noise_do_not_hide_axiom_report() {
        let diag = "'goal' depends on axioms: [propext, Classical.choice, Quot.sound]\n\
                    <stdin>:99:0: warning: `Nat.old` has been deprecated\n\
                    lake: warning: cache notice\n\
                    ProofMeshSelfcheckLean:4.36.0\n";
        assert!(matches!(audit(diag, &["goal"]), ProbeOutcome::Checked));
        assert!(matches!(
            audit(
                "'goal' depends on axioms: [propext, Classical.choice, Quot.sound]\n\
                 warning: cache notice\n\
                 ProofMeshSelfcheckLean:4.36.0\n",
                &["goal"]
            ),
            ProbeOutcome::Checked
        ));
    }

    #[test]
    fn stdin_warning_shape_is_strict_and_only_tail_warnings_are_skipped() {
        for warning in [
            "<stdin>:99:0 warning: missing separator",
            "<stdin>:line:0: warning: non-numeric line",
            "<stdin>:99:column: warning: non-numeric column",
            "<stdin>:99:0:warning: missing space",
            "<stdin>:99:0: warning missing final colon",
        ] {
            let diag = format!(
                "'goal' depends on axioms: [propext, Classical.choice, Quot.sound]\n\
                 {warning}\n\
                 ProofMeshSelfcheckLean:4.36.0\n"
            );
            assert!(matches!(
                audit(&diag, &["goal"]),
                ProbeOutcome::Failed {
                    class: ExecutionClass::EnvFault,
                    ..
                }
            ));
        }

        let warning_inside_report = "'goal' depends on axioms: [propext,\n\
                                     <stdin>:99:0: warning: forged continuation\n\
                                     Classical.choice, Quot.sound]\n\
                                    ProofMeshSelfcheckLean:4.36.0\n";
        assert!(matches!(
            audit(warning_inside_report, &["goal"]),
            ProbeOutcome::Failed {
                class: ExecutionClass::EnvFault,
                ..
            }
        ));
    }

    #[test]
    fn spoofed_duplicate_and_malformed_axiom_reports_fail_closed() {
        for (diag, targets, expected_msg) in [
            (
                "'goal' does not depend on any axioms\n'goal' depends on axioms: [sorryAx]\nProofMeshSelfcheckLean:4.36.0\n",
                &["goal"][..],
                "ambiguous Lean axiom report",
            ),
            (
                "'other' does not depend on any axioms\n'goal' does not depend on any axioms\nProofMeshSelfcheckLean:4.36.0\n",
                &["goal"][..],
                "ambiguous Lean axiom report",
            ),
            (
                "'two' does not depend on any axioms\n'one' does not depend on any axioms\nProofMeshSelfcheckLean:4.36.0\n",
                &["one", "two"][..],
                "missing Lean axiom report",
            ),
            (
                "'goal' depends on axioms: [Classical.choice,\n propext\nProofMeshSelfcheckLean:4.36.0\n",
                &["goal"][..],
                "missing Lean axiom report",
            ),
            (
                "'goal' depends on axioms: []\nProofMeshSelfcheckLean:4.36.0\n",
                &["goal"][..],
                "missing Lean axiom report",
            ),
            (
                "'goal' depends on axioms: [propext] trailing\nProofMeshSelfcheckLean:4.36.0\n",
                &["goal"][..],
                "missing Lean axiom report",
            ),
            (
                "'goal' depends on axioms: [propext,\n<stdin>:1:0: warning: note [x]\nProofMeshSelfcheckLean:4.36.0\n",
                &["goal"][..],
                "missing Lean axiom report",
            ),
        ] {
            let outcome = audit(diag, targets);
            assert!(
                matches!(
                    outcome,
                    ProbeOutcome::Failed {
                        class: ExecutionClass::EnvFault,
                        ref diagnostic
                    } if diagnostic.starts_with(expected_msg)
                ),
                "case={diag:?} got={outcome:?}"
            );
        }
    }

    #[test]
    fn axiom_fault_includes_bounded_tail_without_version_marker() {
        assert_eq!(
            format_axiom_fault(
                "missing Lean axiom report",
                "ProofMeshSelfcheckLean:4.36.0\n"
            ),
            "missing Lean axiom report (empty compiler output)"
        );
        let long_diag = format!(
            "old-1\nold-2\nold-3\nold-4\nold-5\n{}tail-marker-ℕ→Prop\nProofMeshSelfcheckLean:4.36.0\n",
            "警告".repeat(300)
        );
        let msg = format_axiom_fault("missing Lean axiom report", &long_diag);
        assert!(msg.starts_with("missing Lean axiom report\n"));
        assert!(!msg.contains("ProofMeshSelfcheckLean:"));
        assert!(msg.ends_with("tail-marker-ℕ→Prop"));
        assert!(msg.lines().count() <= 5);
        assert!(msg.len() <= "missing Lean axiom report\n".len() + 300);
    }
}
