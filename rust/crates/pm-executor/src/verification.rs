//! Local checks in an already isolated, immutable Lean workspace.
//! This adapter does not provision isolation, grant admission or emit L2 receipts.
use crate::{guard, probe, LeanProbe, Limits, ProbeOutcome, SandboxPolicy, TrustedBaseline};
use pm_verifier_domain::{lean_guard::strict_lean_tokens, ExecutionClass};
use std::{
    collections::BTreeSet,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

pub struct Verifier<'a> {
    pub lean: &'a Path,
    /// Use the pinned Lake environment for project imports.
    pub lake: Option<&'a Path>,
    pub directory: &'a Path,
    pub baseline: TrustedBaseline<'a>,
    pub memory_mb: u32,
    pub threads: u16,
    pub limits: Limits,
    /// Stable path shared by all readers and builders of this Lake workspace.
    pub workspace_lock: &'a Path,
    /// Subprocess OS isolation policy for compiler and Lake invocations.
    pub sandbox: SandboxPolicy,
}

/// Each signature comes from the evaluator and excludes the assignment.
pub struct Module<'a> {
    pub source: &'a str,
    pub signatures: &'a [&'a str],
    pub allowed_imports: &'a BTreeSet<String>,
    pub target_module: Option<&'a str>,
}

#[derive(Debug)]
pub struct Verdict {
    pub ok: bool,
    pub guard_ok: bool,
    pub compiler_checked: bool,
    pub execution_class: Option<ExecutionClass>,
    /// The shared execution axis groups timeouts with resource limits. Keep
    /// the cause separate so a worker can apply the timeout retry policy.
    pub timed_out: bool,
    pub diagnostic: String,
    pub lean_error_digest: String,
    pub elapsed: Duration,
    /// Time spent in the Lean probe, excluding admission and workspace setup.
    pub compile: Option<Duration>,
    pub peak_rss_kb: Option<u64>,
}
impl Verdict {
    pub fn counts_toward_job_outcome(&self) -> bool {
        self.ok || self.execution_class == Some(ExecutionClass::LeanDiag)
    }
}

fn frozen_type_expr(signature: &str) -> Option<String> {
    let normalized = signature.replace("\r\n", "\n");
    let rest = normalized.strip_prefix("theorem ")?;
    let name = rest.split_whitespace().next()?;
    let after_name = rest.strip_prefix(name)?.trim_start();
    let mut depth = 0usize;
    let mut colon_pos = None;
    for (idx, ch) in after_name.char_indices() {
        match ch {
            '(' | '[' | '{' | '⦃' => depth += 1,
            ')' | ']' | '}' | '⦄' => depth = depth.saturating_sub(1),
            ':' if depth == 0 && !after_name[idx..].starts_with(":=") => {
                colon_pos = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let idx = colon_pos?;
    let binders = after_name[..idx].trim();
    let ty = after_name[idx + 1..].trim();
    if ty.is_empty() {
        return None;
    }
    if binders.is_empty() {
        Some(format!("({ty})"))
    } else {
        Some(format!("(∀ {binders}, ({ty}))"))
    }
}

fn frozen<'a>(visible: &str, signature: &'a str) -> Option<&'a str> {
    let name = signature
        .strip_prefix("theorem ")?
        .split_whitespace()
        .next()?;
    if !probe::valid_declaration(name) || !signature.contains(':') {
        return None;
    }
    let signature = signature.replace("\r\n", "\n");
    let mut words = visible
        .split(|ch: char| !ch.is_alphanumeric() && !matches!(ch, '_' | '.' | '\''))
        .filter(|w| !w.is_empty())
        .peekable();
    let mut declarations = 0;
    while let Some(token) = words.next() {
        if matches!(token, "theorem" | "lemma" | "def" | "abbrev") && words.peek() == Some(&name) {
            declarations += 1;
        }
    }
    if declarations != 1 {
        return None;
    }
    let matches = visible
        .match_indices(&signature)
        .filter(|(i, _)| {
            let prefix = visible[..*i].rsplit('\n').next().unwrap_or("");
            let tail = &visible[*i + signature.len()..];
            prefix.trim_matches([' ', '\t']).is_empty()
                && tail.starts_with(char::is_whitespace)
                && tail
                    .trim_start()
                    .strip_prefix(":=")
                    .is_some_and(|s| s.is_empty() || s.starts_with(char::is_whitespace))
        })
        .count();
    (matches == 1).then_some(name)
}

/// Deliberately separate from a strict proof verdict. Placeholders may remain.
#[derive(Debug)]
pub struct TemplateResult {
    pub elaborated: bool,
    pub compiler_checked: bool,
    pub guard_ok: bool,
    pub execution_class: Option<ExecutionClass>,
    pub diagnostic: String,
    pub lean_error_digest: String,
    pub elapsed: Duration,
    /// Time spent in the Lean probe, excluding admission and workspace setup.
    pub compile: Option<Duration>,
    pub peak_rss_kb: Option<u64>,
}

fn mask_placeholders(source: &str) -> String {
    let mut text = source.as_bytes().to_vec();
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    for (pos, _) in source.match_indices("sorry") {
        if (pos == 0 || !word(text[pos - 1])) && text.get(pos + 5).is_none_or(|b| !word(*b)) {
            text[pos..pos + 5].fill(b' ');
        }
    }
    String::from_utf8(text).expect("only ASCII bytes replaced")
}

#[derive(Clone, Copy)]
enum Check<'a> {
    Strict,
    #[cfg(target_os = "linux")]
    Overlay(&'a crate::overlay::Prepared),
    #[cfg(target_os = "linux")]
    Preflight(crate::preflight::Toolkit<'a>),
    Template,
    Axioms(&'a str),
    Environment,
}

impl Verifier<'_> {
    /// Compile a fixed environment probe. A successful measurement is not an admission grant.
    pub fn check_environment(
        &self,
        imports: &[&str],
        stop: &AtomicBool,
    ) -> Result<String, ExecutionClass> {
        self.check_environment_diagnostic(imports, stop)
            .map_err(|(class, _)| class)
    }

    /// Preserve the probe diagnostic for resource and timeout classification.
    pub fn check_environment_diagnostic(
        &self,
        imports: &[&str],
        stop: &AtomicBool,
    ) -> Result<String, (ExecutionClass, String)> {
        if imports.is_empty() || imports.len() > 1024 {
            return Err((
                ExecutionClass::EnvFault,
                "invalid environment imports".into(),
            ));
        }
        let mut source = String::new();
        let mut allowed = BTreeSet::new();
        for name in imports {
            if !name.is_ascii() || !probe::valid_declaration(name) || name.len() > 1024 {
                return Err((
                    ExecutionClass::EnvFault,
                    "invalid environment imports".into(),
                ));
            }
            source.push_str(&format!("import {name}\n"));
            allowed.insert((*name).to_owned());
        }
        source.push_str("theorem proofMeshSelfcheck : 1 + 1 = 2 := by decide");
        let result = self.check(
            &Module {
                source: &source,
                signatures: &["theorem proofMeshSelfcheck : 1 + 1 = 2"],
                allowed_imports: &allowed,
                target_module: None,
            },
            stop,
            Check::Environment,
            None,
        );
        if result.ok {
            Ok(self
                .baseline
                .lean_toolchain
                .trim_start_matches("leanprover/lean4:v")
                .into())
        } else {
            let class = match result.execution_class {
                Some(ExecutionClass::ResourceLimit) => ExecutionClass::ResourceLimit,
                Some(ExecutionClass::Transport) => ExecutionClass::Transport,
                _ => ExecutionClass::EnvFault,
            };
            Err((class, result.diagnostic))
        }
    }

    /// Independent AXIOMS lane. Require a visible local theorem, never just an imported name.
    pub fn check_axioms(
        &self,
        source: &str,
        target: &str,
        allowed_imports: &BTreeSet<String>,
        stop: &AtomicBool,
    ) -> Verdict {
        self.check(
            &Module {
                source,
                signatures: &[],
                allowed_imports,
                target_module: Some(target),
            },
            stop,
            Check::Axioms(target),
            None,
        )
    }

    /// Run once and require independent axiom evidence for every frozen theorem.
    pub fn verify(&self, module: &Module<'_>, stop: &AtomicBool) -> Verdict {
        self.check(module, stop, Check::Strict, None)
    }

    /// Opt-in strict verification backed by an isolated single-threaded prewarm
    /// supervisor (`ProofMesh-Verifier#57` Plan C), with automatic fallback to
    /// cold `lean --stdin` for ineligible imports or supervisor anomalies.
    pub fn verify_with_prewarm(
        &self,
        module: &Module<'_>,
        pool: &crate::prewarm::PrewarmPool,
        stop: &AtomicBool,
    ) -> Verdict {
        self.check(module, stop, Check::Strict, Some(pool))
    }

    #[cfg(target_os = "linux")]
    pub fn verify_with_overlays(
        &self,
        module: &Module<'_>,
        overlays: &crate::overlay::Prepared,
        stop: &AtomicBool,
    ) -> Verdict {
        self.check(module, stop, Check::Overlay(overlays), None)
    }

    /// L2 is never inferred from a strict L1 result. The operator supplies the
    /// heavy-tier verifier configuration and a mandatory trusted guard launcher.
    #[cfg(target_os = "linux")]
    pub fn preflight(
        &self,
        module: &Module<'_>,
        toolkit: crate::preflight::Toolkit<'_>,
        stop: &AtomicBool,
    ) -> Verdict {
        self.check(module, stop, Check::Preflight(toolkit), None)
    }

    pub fn verify_template(&self, module: &Module<'_>, stop: &AtomicBool) -> TemplateResult {
        self.template_from_verdict(self.check(module, stop, Check::Template, None))
    }

    /// Opt-in template elaboration backed by an isolated prewarm supervisor.
    pub fn verify_template_with_prewarm(
        &self,
        module: &Module<'_>,
        pool: &crate::prewarm::PrewarmPool,
        stop: &AtomicBool,
    ) -> TemplateResult {
        self.template_from_verdict(self.check(module, stop, Check::Template, Some(pool)))
    }

    fn template_from_verdict(&self, r: Verdict) -> TemplateResult {
        TemplateResult {
            elaborated: r.ok,
            compiler_checked: r.compiler_checked,
            guard_ok: r.guard_ok,
            execution_class: r.execution_class,
            diagnostic: r.diagnostic,
            lean_error_digest: r.lean_error_digest,
            elapsed: r.elapsed,
            compile: r.compile,
            peak_rss_kb: r.peak_rss_kb,
        }
    }

    fn check(
        &self,
        module: &Module<'_>,
        stop: &AtomicBool,
        mode: Check<'_>,
        prewarm: Option<&crate::prewarm::PrewarmPool>,
    ) -> Verdict {
        let template = matches!(mode, Check::Template);
        use ExecutionClass::*;
        crate::reset_thread_peak_rss_kb();
        let start = Instant::now();
        let compile = std::cell::Cell::new(None);
        let finish =
            |guard_ok, compiler_checked, class: Option<ExecutionClass>, message: &str| Verdict {
                ok: class.is_none() && guard_ok && compiler_checked,
                guard_ok,
                compiler_checked,
                execution_class: class,
                timed_out: false,
                diagnostic: message.chars().take(4096).collect(),
                lean_error_digest: message
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .take(300)
                    .collect(),
                elapsed: start.elapsed(),
                compile: compile.get(),
                peak_rss_kb: crate::take_thread_peak_rss_kb(),
            };
        let timeout = |message: &str| Verdict {
            timed_out: true,
            ..finish(true, false, Some(ResourceLimit), message)
        };
        if stop.load(Ordering::Acquire) {
            return finish(true, false, Some(Transport), "verification cancelled");
        }
        let standalone_l1 = matches!(mode, Check::Strict) && module.target_module.is_none();
        if (module.signatures.is_empty() && !matches!(mode, Check::Axioms(_)))
            || !pm_verifier_contract::lean::valid_signature_sizes(module.signatures, standalone_l1)
        {
            return finish(
                false,
                false,
                Some(EnvFault),
                "invalid frozen declaration set",
            );
        }
        let header = guard::check_import_header(
            module.source,
            Some(module.allowed_imports),
            module.target_module,
            guard::MAX_COMMUNITY_IMPORTS,
        )
        .expect("constant community limit");
        if !header.errors.is_empty() {
            return finish(false, false, Some(LeanDiag), &header.errors.join("\n"));
        }
        if module.source.contains("@[simp]") {
            return finish(
                false,
                false,
                Some(LeanDiag),
                "global @[simp] attribute is not allowed (use @[local simp])",
            );
        }
        let issues = if matches!(mode, Check::Environment) {
            Vec::new()
        } else if template {
            strict_lean_tokens(&mask_placeholders(module.source))
        } else {
            strict_lean_tokens(module.source)
        };
        if !issues.is_empty() {
            return finish(false, false, Some(LeanDiag), &issues.join("\n"));
        }
        let visible = guard::mask_comments(module.source)
            .expect("balanced header")
            .replace("\r\n", "\n");
        let mut names = BTreeSet::new();
        let mut targets = Vec::new();
        if let Check::Axioms(target) = mode {
            if !probe::valid_declaration(target) {
                return finish(false, false, Some(EnvFault), "invalid audit target");
            }
            if visible
                .lines()
                .filter(|line| {
                    line.trim_start()
                        .strip_prefix("theorem ")
                        .is_some_and(|rest| rest.split_whitespace().next() == Some(target))
                })
                .count()
                != 1
            {
                return finish(
                    false,
                    false,
                    Some(LeanDiag),
                    "expected exactly one local audit declaration",
                );
            }
            targets.push(target);
        }
        let mut frozen_types = Vec::with_capacity(module.signatures.len());
        for signature in module.signatures {
            if !signature
                .strip_prefix("theorem ")
                .and_then(|s| s.split_whitespace().next())
                .is_some_and(probe::valid_declaration)
                || !signature.contains(':')
            {
                return finish(false, false, Some(EnvFault), "invalid frozen signature");
            }
            let Some(type_expr) = frozen_type_expr(signature) else {
                return finish(false, false, Some(EnvFault), "invalid frozen signature");
            };
            let Some(name) = frozen(&visible, signature) else {
                return finish(
                    true,
                    false,
                    Some(LeanDiag),
                    "expected exactly one frozen theorem signature",
                );
            };
            if !names.insert(name) {
                return finish(false, false, Some(EnvFault), "duplicate audit target");
            }
            targets.push(name);
            frozen_types.push(type_expr);
        }
        let Some(qualified) = crate::scope::resolve(&visible, &targets) else {
            return finish(
                false,
                false,
                Some(LeanDiag),
                "unsupported or ambiguous declaration scope",
            );
        };
        let targets = qualified.iter().map(String::as_str).collect::<Vec<_>>();
        let frozen_checks: Vec<(&str, String)> =
            if matches!(mode, Check::Environment | Check::Axioms(_)) {
                Vec::new()
            } else {
                targets.iter().copied().zip(frozen_types).collect()
            };
        #[cfg(target_os = "linux")]
        let _reader = match crate::workspace_lock(
            self.workspace_lock,
            false,
            Limits {
                timeout: self.limits.timeout.saturating_sub(start.elapsed()),
                ..self.limits
            },
            stop,
        ) {
            Ok(Ok(lock)) => lock,
            Ok(Err(crate::Termination::Cancelled)) => {
                return finish(true, false, Some(Transport), "verification cancelled")
            }
            Ok(Err(crate::Termination::TimedOut)) => {
                return timeout("workspace lock deadline exceeded")
            }
            Ok(Err(_)) | Err(_) => {
                return finish(true, false, Some(EnvFault), "workspace lock unavailable")
            }
        };
        let version = match self.baseline.checked_deployed_version(self.directory) {
            Ok(v) => v,
            Err(e) => return finish(true, false, Some(EnvFault), e),
        };
        let (lean_path, overlay_root): (Option<&std::ffi::OsStr>, Option<&Path>) = match mode {
            #[cfg(target_os = "linux")]
            Check::Overlay(plan) => match plan.path_for(self) {
                Some(path) => (Some(path), Some(plan.root())),
                None => return finish(true, false, Some(EnvFault), "overlay evidence mismatch"),
            },
            _ => (None, None),
        };
        let mut limits = self.limits;
        #[cfg(target_os = "linux")]
        if let Check::Preflight(toolkit) = mode {
            let Some(target) = module.target_module else {
                return finish(false, false, Some(EnvFault), "missing L2 target");
            };
            if targets.as_slice() != [target] || self.lake.is_none() {
                return finish(
                    false,
                    false,
                    Some(EnvFault),
                    "L2 target or environment mismatch",
                );
            }
            limits.timeout = limits.timeout.saturating_sub(start.elapsed());
            match toolkit.check(module, target, limits, &self.sandbox, stop) {
                Ok(bytes) => limits.output_bytes = limits.output_bytes.saturating_sub(bytes),
                Err(crate::preflight::ToolkitError::TimedOut) => {
                    return timeout("Toolkit preflight deadline exceeded")
                }
                Err(crate::preflight::ToolkitError::Failed(class)) => {
                    return finish(
                        true,
                        false,
                        Some(class),
                        "Toolkit preflight did not complete",
                    )
                }
            }
            limits.timeout = self.limits.timeout;
            if limits.output_bytes == 0 {
                return finish(
                    true,
                    false,
                    Some(ResourceLimit),
                    "preflight diagnostic budget exhausted",
                );
            }
        }
        limits.timeout = self.limits.timeout.saturating_sub(start.elapsed());
        if limits.timeout.is_zero() {
            return timeout("verification deadline exceeded");
        }
        #[cfg(target_os = "linux")]
        let use_lean_path_cache = !matches!(mode, Check::Overlay(_) | Check::Preflight(_));
        #[cfg(not(target_os = "linux"))]
        let use_lean_path_cache = true;
        let mut threads = self.threads;
        let cached_lean_path = if use_lean_path_cache && lean_path.is_none() {
            if let Some(lake) = self.lake {
                match crate::lean_path::resolve(self, lake, limits, stop) {
                    crate::lean_path::Resolution::Cached(path, effective_threads) => {
                        threads = effective_threads;
                        Some(path)
                    }
                    crate::lean_path::Resolution::Unsupported => None,
                    crate::lean_path::Resolution::EnvFault(msg) => {
                        return finish(true, false, Some(EnvFault), &msg)
                    }
                    crate::lean_path::Resolution::Cancelled => {
                        return finish(true, false, Some(Transport), "verification cancelled")
                    }
                    crate::lean_path::Resolution::TimedOut => {
                        return timeout("verification deadline exceeded")
                    }
                    crate::lean_path::Resolution::ResourceLimit(msg) => {
                        return finish(true, false, Some(ResourceLimit), msg)
                    }
                }
            } else {
                None
            }
        } else {
            None
        };
        limits.timeout = self.limits.timeout.saturating_sub(start.elapsed());
        if limits.timeout.is_zero() {
            return timeout("verification deadline exceeded");
        }
        let effective_lean_path = lean_path.or(cached_lean_path.as_deref());
        let effective_lake = if effective_lean_path.is_some() {
            None
        } else {
            self.lake
        };
        let request = LeanProbe {
            lean: self.lean,
            directory: self.directory,
            source: module.source,
            declaration: targets[0],
            memory_mb: self.memory_mb,
            threads,
        };
        let make_audit = || {
            if template {
                probe::Audit::Template
            } else {
                probe::Audit::Strict(&targets)
            }
        };
        let mut ro_binds = Vec::new();
        if let Some(root) = overlay_root {
            ro_binds.push(root);
        }
        let mut probe_started = Instant::now();
        let prewarm_outcome = match (prewarm, mode) {
            (Some(pool), Check::Strict | Check::Template) => pool.try_execute_targets(
                &request,
                limits,
                stop,
                version,
                &self.baseline,
                make_audit(),
                &frozen_checks,
                effective_lean_path,
                &self.sandbox,
            ),
            _ => None,
        };
        let result = match prewarm_outcome {
            Some(Ok((outcome, peak_rss_kb))) => {
                crate::record_thread_peak_rss_kb(peak_rss_kb);
                outcome
            }
            Some(Err((_timed_out, peak_rss_kb))) => {
                crate::record_thread_peak_rss_kb(peak_rss_kb);
                compile.set(Some(probe_started.elapsed()));
                return timeout("probe exceeded its time budget");
            }
            None => {
                if stop.load(Ordering::Acquire) {
                    return finish(true, false, Some(Transport), "verification cancelled");
                }
                limits.timeout = self.limits.timeout.saturating_sub(start.elapsed());
                if limits.timeout.is_zero() {
                    return timeout("verification deadline exceeded");
                }
                probe_started = Instant::now();
                match probe::execute_targets(
                    &request,
                    limits,
                    stop,
                    Some(version),
                    make_audit(),
                    &frozen_checks,
                    effective_lake,
                    effective_lean_path,
                    &self.sandbox,
                    &ro_binds,
                ) {
                    Ok(outcome) => outcome,
                    Err(probe::TimedOut) => {
                        compile.set(Some(probe_started.elapsed()));
                        return timeout("probe exceeded its time budget");
                    }
                }
            }
        };
        if stop.load(Ordering::Acquire) {
            return finish(true, false, Some(Transport), "verification cancelled");
        }
        compile.set(Some(probe_started.elapsed()));
        match result {
            ProbeOutcome::Checked => finish(true, true, None, ""),
            ProbeOutcome::Failed { class, diagnostic } => {
                let message = diagnostic
                    .lines()
                    .filter(|line| !line.starts_with("ProofMeshSelfcheckLean:"))
                    .collect::<Vec<_>>()
                    .join("\n");
                let message = if class == LeanDiag {
                    crate::diagnostics::errors_first(&message)
                } else {
                    message
                };
                finish(true, class == LeanDiag, Some(class), &message)
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Verifier<'_> {
    /// Only for modules in an operator-controlled Lake project. Lake owns its
    /// incremental build cache. A zero exit without an object is not a build.
    pub fn build_module(&self, name: &str, stop: &AtomicBool) -> ProbeOutcome {
        self.build_module_inner(name, None, stop)
    }

    /// Compare the already deployed module to the request under the same
    /// exclusive lock as Lake. Never write or evaluate the submitted bytes.
    pub fn build_bound_module(&self, name: &str, source: &[u8], stop: &AtomicBool) -> ProbeOutcome {
        self.build_module_inner(name, Some(source), stop)
    }

    fn build_module_inner(
        &self,
        name: &str,
        source: Option<&[u8]>,
        stop: &AtomicBool,
    ) -> ProbeOutcome {
        use crate::Termination;
        use pm_verifier_domain::ExecutionClass::*;
        use std::ffi::OsStr;
        let start = Instant::now();
        let fail = |class, message: &str| ProbeOutcome::Failed {
            class,
            diagnostic: message.into(),
        };
        let Some(lake) = self.lake else {
            return fail(EnvFault, "Lake unavailable");
        };
        if !name.is_ascii()
            || !probe::valid_declaration(name)
            || name.len() > guard::MAX_PROOF_BYTES
            || !lake.is_absolute()
        {
            return fail(EnvFault, "invalid module build configuration");
        }
        let _writer = match crate::workspace_lock(self.workspace_lock, true, self.limits, stop) {
            Ok(Ok(lock)) => lock,
            Ok(Err(Termination::Cancelled)) => return fail(Transport, "build cancelled"),
            Ok(Err(Termination::TimedOut)) => {
                return fail(ResourceLimit, "workspace lock deadline exceeded")
            }
            Ok(Err(_)) | Err(_) => return fail(EnvFault, "workspace lock unavailable"),
        };
        let version = match self.baseline.checked_deployed_version(self.directory) {
            Ok(v) => v,
            Err(e) => return fail(EnvFault, e),
        };
        let matches_source = || {
            source.is_none_or(|bytes| {
                use std::{fs, io::Read, os::unix::fs::OpenOptionsExt};
                let path = self
                    .directory
                    .join(name.replace('.', "/"))
                    .with_extension("lean");
                if bytes.is_empty()
                    || bytes.len() > guard::MAX_PROOF_BYTES
                    || path.canonicalize().as_ref().ok() != Some(&path)
                {
                    return false;
                }
                let Ok(file) = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(path)
                else {
                    return false;
                };
                let mut actual = Vec::new();
                file.metadata()
                    .is_ok_and(|meta| meta.is_file() && meta.len() == bytes.len() as u64)
                    && file
                        .take(bytes.len() as u64 + 1)
                        .read_to_end(&mut actual)
                        .is_ok()
                    && actual == bytes
            })
        };
        if !matches_source() {
            return fail(EnvFault, "deployed module source mismatch");
        }
        let target = format!("+{name}:olean");
        let mut remaining = self.limits;
        for args in [vec!["--version"], vec!["build", &target]] {
            remaining.timeout = self.limits.timeout.saturating_sub(start.elapsed());
            if remaining.timeout.is_zero() {
                return fail(ResourceLimit, "module build deadline exceeded");
            }
            if remaining.output_bytes == 0 {
                return fail(ResourceLimit, "module build output limit exceeded");
            }
            let argv: Vec<_> = args.iter().map(OsStr::new).collect();
            let writable: &[&Path] = if args[0] == "build" {
                &[self.directory]
            } else {
                &[]
            };
            // Cap both Lake and the Lean processes it starts. A writable
            // build may already have changed the workspace, so never replay it.
            let Ok(out) = crate::run_with_lean_env(
                lake,
                &argv,
                self.directory,
                b"",
                &crate::RunOptions {
                    limits: remaining,
                    sandbox: &self.sandbox,
                    readonly_stdin: false,
                    writable_binds: writable,
                    ro_binds: &[],
                },
                stop,
                crate::LeanEnv {
                    threads: Some(self.threads),
                    ..Default::default()
                },
            ) else {
                return fail(EnvFault, "Lake unavailable");
            };
            remaining.output_bytes -= out.diagnostic.len();
            match out.termination {
                Termination::Cancelled => return fail(Transport, "build cancelled"),
                Termination::TimedOut => {
                    return fail(ResourceLimit, "module build deadline exceeded")
                }
                Termination::OutputLimit => {
                    return fail(ResourceLimit, "module build output limit exceeded")
                }
                Termination::Exited(status) if !status.success() => {
                    if let Some(reason) =
                        probe::resource_failure(&status, &String::from_utf8_lossy(&out.diagnostic))
                    {
                        return fail(ResourceLimit, reason);
                    }
                    return fail(EnvFault, "module build failed");
                }
                Termination::Exited(_) => {}
            }
            if args[0] == "--version"
                && !String::from_utf8_lossy(&out.diagnostic)
                    .trim_end()
                    .ends_with(&format!("(Lean version {version})"))
            {
                return fail(EnvFault, "Lake toolchain mismatch");
            }
        }
        crate::lean_path::invalidate_directory(self.directory);
        let object = self
            .directory
            .join(".lake/build/lib/lean")
            .join(name.replace('.', "/"))
            .with_extension("olean");
        if stop.load(Ordering::Acquire) {
            return fail(Transport, "build cancelled");
        }
        if !object
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.len() > 0)
            || self.baseline.checked_deployed_version(self.directory) != Ok(version)
            || !matches_source()
        {
            return fail(EnvFault, "missing module object or changed baseline");
        }
        ProbeOutcome::Checked
    }
}
