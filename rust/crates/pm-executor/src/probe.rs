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

fn has_source_error(diagnostic: &str) -> bool {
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

const MEMORY_LIMIT: &str = "Lean reached its configured memory limit (-M)";

// Match the verifier's direct process signals and the corresponding shell exit codes.
fn resource_failure(status: &ExitStatus, diagnostic: &str) -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    use std::os::unix::process::ExitStatusExt;
    let code = status.code();
    #[cfg(target_os = "linux")]
    let code = code.or_else(|| status.signal().map(|signal| 128 + signal));
    match code {
        Some(137) => return Some("compiler process killed by sandbox OOM or SIGKILL (exit 137)"),
        Some(124 | 143) => return Some("compiler process exceeded its sandbox time budget"),
        Some(134) if diagnostic.lines().any(lean_memory_abort) => {
            return Some(MEMORY_LIMIT);
        }
        Some(134) if diagnostic.lines().any(bad_alloc_abort) => {
            return Some("compiler aborted with std::bad_alloc (out of memory)");
        }
        _ => {}
    }
    // Python's reported_out_of_memory matches complete words, case-insensitively.
    let text = diagnostic.to_ascii_lowercase();
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let oom = text.match_indices("out of memory").any(|(i, matched)| {
        !text[..i].ends_with(word) && !text[i + matched.len()..].starts_with(word)
    });
    oom.then_some("compiler reported out of memory")
}

// A source error quoting memory_exception is not a runtime abort.
fn lean_memory_abort(line: &str) -> bool {
    line.strip_prefix(concat!(
        "libc++abi: terminating due to uncaught exception of type lean::memory_exception: ",
        "excessive memory consumption detected at '",
    ))
    .and_then(|s| s.strip_suffix("' (potential solution: increase memory consumption threshold)"))
    .is_some_and(|site| !site.is_empty() && !site.contains(['\'', '\r']))
}

fn bad_alloc_abort(line: &str) -> bool {
    let trimmed = line.trim_end_matches('\r');
    trimmed
        == "libc++abi: terminating due to uncaught exception of type std::bad_alloc: std::bad_alloc"
        || trimmed == "terminate called after throwing an instance of 'std::bad_alloc'"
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
}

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

fn insert_frozen_bindings(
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

fn remap_stdin_lines(diagnostic: &str, insert_after_line: usize, injected_lines: usize) -> String {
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
) -> ProbeOutcome {
    let targets = match audit {
        Audit::Strict(names) => names,
        Audit::Template => &[],
    };
    let fail = |class, diagnostic| ProbeOutcome::Failed { class, diagnostic };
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
    let threads = probe.threads.to_string();
    let args = [
        "-M",
        &memory,
        "-j",
        &threads,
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
    let started = std::time::Instant::now();
    let readonly_stdin = lake.is_none() && sandbox.readonly_stdin();
    let mut ro_paths: Vec<&Path> = ro_binds.to_vec();
    if lake.is_some() {
        ro_paths.push(probe.lean);
    }
    let output = match run_with_lean_env(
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
            sysroot: None,
        },
    ) {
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
    let verify_version_cli = |expected: &str| -> bool {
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
            return false;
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
                sysroot: None,
            },
        ) else {
            return false;
        };
        matches!(out.termination, Termination::Exited(s) if s.success())
            && String::from_utf8_lossy(&out.diagnostic)
                .starts_with(&format!("Lean (version {expected},"))
    };
    let wrong_compiler = || {
        fail(
            ExecutionClass::EnvFault,
            "resolved Lean version does not match the pinned verifier baseline".into(),
        )
    };
    match output.termination {
        Termination::Cancelled => fail(ExecutionClass::Transport, "probe cancelled".into()),
        Termination::TimedOut => fail(
            ExecutionClass::ResourceLimit,
            "probe exceeded its time budget".into(),
        ),
        Termination::OutputLimit => fail(
            ExecutionClass::ResourceLimit,
            "probe exceeded its diagnostic budget".into(),
        ),
        Termination::Exited(status) if !status.success() => {
            if let Some(reason) = resource_failure(&status, &diagnostic) {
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
                    let verified_on_header_abort =
                        first_version.is_none() && expected_version.is_some_and(verify_version_cli);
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
            audit_axiom_reports(&diagnostic, targets)
        }
    }
}

const AXIOM_FAULT_TAIL_BYTES: usize = 512;

#[derive(Debug, PartialEq, Eq)]
struct AxiomReport<'a> {
    name: &'a str,
    axioms: Vec<String>,
}

fn format_axiom_fault(reason: &str, diagnostic: &str) -> String {
    let filtered = diagnostic
        .lines()
        .filter(|line| !line.starts_with("ProofMeshSelfcheckLean:"))
        .collect::<Vec<_>>()
        .join("\n");
    let trimmed = filtered.trim();
    if trimmed.is_empty() {
        return format!("{reason} (empty compiler output)");
    }
    let tail = if trimmed.len() <= AXIOM_FAULT_TAIL_BYTES {
        trimmed
    } else {
        let mut start = trimmed.len() - AXIOM_FAULT_TAIL_BYTES;
        while start < trimmed.len() && !trimmed.is_char_boundary(start) {
            start += 1;
        }
        &trimmed[start..]
    };
    format!("{reason}\n{tail}")
}

/// Parse all Lean `#print axioms` reports from compiler output, handling both
/// single-line reports and multi-line lists wrapped at Lean's 120-column
/// `Std.Format.defWidth`. Fails closed on unclosed or malformed axiom lists.
fn parse_axiom_reports(diagnostic: &str) -> Result<Vec<AxiomReport<'_>>, ()> {
    let lines: Vec<&str> = diagnostic
        .lines()
        .filter(|line| !line.starts_with("ProofMeshSelfcheckLean:"))
        .collect();
    let mut reports = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim_end();
        if let Some(name) = line
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix("' does not depend on any axioms"))
            .filter(|name| !name.is_empty() && !name.chars().any(char::is_whitespace))
        {
            reports.push(AxiomReport {
                name,
                axioms: Vec::new(),
            });
            i += 1;
            continue;
        }
        if let Some((name, after_colon)) = line
            .strip_prefix('\'')
            .and_then(|s| s.split_once("' depends on axioms:"))
            .filter(|(name, _)| !name.is_empty() && !name.chars().any(char::is_whitespace))
        {
            let rest = after_colon.trim();
            let first_chunk = if rest.is_empty() {
                i += 1;
                if i >= lines.len() {
                    return Err(());
                }
                lines[i].trim().strip_prefix('[').ok_or(())?
            } else {
                rest.strip_prefix('[').ok_or(())?
            };
            let mut body = String::new();
            let mut current = first_chunk;
            let mut closed = false;
            loop {
                if let Some((before, after)) = current.split_once(']') {
                    if !after.trim().is_empty() {
                        return Err(());
                    }
                    body.push_str(before);
                    closed = true;
                    break;
                }
                body.push_str(current);
                body.push(' ');
                i += 1;
                if i >= lines.len() {
                    break;
                }
                current = lines[i].trim();
            }
            if !closed || body.contains('[') {
                return Err(());
            }
            let mut axioms = Vec::new();
            for raw_item in body.split(',') {
                let item = raw_item.trim();
                if item.is_empty() || item.chars().any(char::is_whitespace) {
                    return Err(());
                }
                axioms.push(item.to_owned());
            }
            if axioms.is_empty() {
                return Err(());
            }
            reports.push(AxiomReport { name, axioms });
            i += 1;
            continue;
        }
        i += 1;
    }
    Ok(reports)
}

fn audit_axiom_reports(diagnostic: &str, targets: &[&str]) -> ProbeOutcome {
    let fail = |class, msg| ProbeOutcome::Failed {
        class,
        diagnostic: msg,
    };
    let Ok(reports) = parse_axiom_reports(diagnostic) else {
        return fail(
            ExecutionClass::EnvFault,
            format_axiom_fault("missing Lean axiom report", diagnostic),
        );
    };
    if reports.len() > targets.len() {
        return fail(
            ExecutionClass::EnvFault,
            format_axiom_fault("ambiguous Lean axiom report", diagnostic),
        );
    }
    if reports.len() < targets.len()
        || reports
            .iter()
            .zip(targets.iter())
            .any(|(report, &expected)| report.name != expected)
    {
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
        let target = "ProofMesh.Node_p375_exclude_two_smooth_divisors_60_61_hi_no37_no41_div43_div47_div31_div53.goal";
        let wrapped = format!(
            "<stdin>:416:50: warning: Variable name `hcop` is not explicitly referenced.\n\
             '{target}' depends on axioms: [Classical.choice,\n\
              Quot.sound,\n\
              propext]\n\
             ProofMeshSelfcheckLean:4.36.0\n"
        );
        assert!(matches!(
            audit_axiom_reports(&wrapped, &[target]),
            ProbeOutcome::Checked
        ));

        let next_line_bracket = format!(
            "ProofMeshSelfcheckLean:4.36.0\n\
             '{target}' depends on axioms:\n\
             [Classical.choice,\n\
              propext]\n"
        );
        assert!(matches!(
            audit_axiom_reports(&next_line_bracket, &[target]),
            ProbeOutcome::Checked
        ));

        let forbidden_multiline = format!(
            "'{target}' depends on axioms: [Classical.choice,\n\
              customAx,\n\
              propext]\n\
             ProofMeshSelfcheckLean:4.36.0\n"
        );
        assert!(matches!(
            audit_axiom_reports(&forbidden_multiline, &[target]),
            ProbeOutcome::Failed {
                class: ExecutionClass::LeanDiag,
                ..
            }
        ));
    }

    #[test]
    fn trailing_warnings_and_stderr_noise_do_not_hide_axiom_report() {
        let diag = "'goal' depends on axioms: [propext, Classical.choice, Quot.sound]\n\
                    <stdin>:99:0: warning: `Nat.old` has been deprecated\n\
                    lake: warning: cache notice\n\
                    ProofMeshSelfcheckLean:4.36.0\n";
        assert!(matches!(
            audit_axiom_reports(diag, &["goal"]),
            ProbeOutcome::Checked
        ));
    }

    #[test]
    fn spoofed_duplicate_and_malformed_axiom_reports_fail_closed() {
        for (diag, targets, expected_msg) in [
            (
                "'goal' does not depend on any axioms\n'goal' depends on axioms: [sorryAx]\n",
                &["goal"][..],
                "ambiguous Lean axiom report",
            ),
            (
                "'other' does not depend on any axioms\n'goal' does not depend on any axioms\n",
                &["goal"][..],
                "ambiguous Lean axiom report",
            ),
            (
                "'two' does not depend on any axioms\n'one' does not depend on any axioms\n",
                &["one", "two"][..],
                "missing Lean axiom report",
            ),
            (
                "'goal' depends on axioms: [Classical.choice,\n propext\n",
                &["goal"][..],
                "missing Lean axiom report",
            ),
            (
                "'goal' depends on axioms: []\n",
                &["goal"][..],
                "missing Lean axiom report",
            ),
            (
                "'goal' depends on axioms: [propext] trailing\n",
                &["goal"][..],
                "missing Lean axiom report",
            ),
            (
                "'goal' depends on axioms: [propext,\n<stdin>:1:0: warning: note [x]\n",
                &["goal"][..],
                "missing Lean axiom report",
            ),
        ] {
            let outcome = audit_axiom_reports(diag, targets);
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
            "ProofMeshSelfcheckLean:4.36.0\n{}tail-marker-ℕ→Prop\n",
            "警告".repeat(300)
        );
        let msg = format_axiom_fault("missing Lean axiom report", &long_diag);
        assert!(msg.starts_with("missing Lean axiom report\n"));
        assert!(!msg.contains("ProofMeshSelfcheckLean:"));
        assert!(msg.ends_with("tail-marker-ℕ→Prop"));
        assert!(msg.len() <= "missing Lean axiom report\n".len() + 512);
    }
}
