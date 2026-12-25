//! Local plan loading, validation, Lean 4 verification, and hardened Lab Runner v1 execution.
use super::ServiceConfig;
use pm_domain::ExecutionClass;
use pm_executor::{
    verification::{Module, Verifier},
    Limits, TrustedBaseline,
};
use pm_verifier_contract::lean::LeanLane;
use pm_verifier_contract::protocol::{
    is_valid_sha256_hex, FailureClass, Outcome, Request, MAX_DETAIL_LEN, SCHEMA_VERSION,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env,
    fs::{self, DirBuilder, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

pub(super) const DEFAULT_LEAN_TIMEOUT_SECS: u64 = 180;
const MAX_LEAN_TIMEOUT_SECS: u64 = 600;
// Ordinary Lean tasks retain a small default. Mathlib imports are promoted to
// the larger budget in build_plan and rejected below if an explicit plan
// still supplies less than that minimum.
pub(super) const DEFAULT_LEAN_MEMORY_MB: u32 = 1024;
pub(super) const MATHLIB_LEAN_MEMORY_MB: u32 = 8192;
pub(super) const MIN_LEAN_MEMORY_MB: u32 = 256;
pub(super) const MAX_LEAN_MEMORY_MB: u32 = 32_768;
pub(super) const MIN_LEAN_THREADS: u16 = 1;
pub(super) const MAX_LEAN_THREADS: u16 = 64;
pub(super) const MAX_REMOTE_PAYLOAD_BYTES: u64 = 2_621_440;
const DEFAULT_RUNNER_TIMEOUT_SECS: u64 = 60;
const MAX_RUNNER_TIMEOUT_SECS: u64 = 120;
const DEFAULT_RUNNER_OUTPUT_BYTES: usize = 65_536;
const MAX_RUNNER_OUTPUT_BYTES: usize = 262_144;
const MAX_RUNNER_INPUT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PLAN_BYTES: u64 = 2 * 1024 * 1024;
const MAX_RUNNER_ARGS: usize = 64;
const MAX_RUNNER_ARG_BYTES: usize = 4_096;

pub(super) fn is_safe_abs_path(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|c| matches!(c, Component::ParentDir))
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum Plan {
    Lean(LeanPlan),
    Runner(RunnerPlan),
}

impl Plan {
    fn request(&self) -> &Request {
        match self {
            Self::Lean(p) => &p.request,
            Self::Runner(p) => &p.request,
        }
    }
}

pub(super) struct LeanPlan {
    pub(super) request: Request,
    pub(super) source: String,
    pub(super) signatures: Vec<String>,
    pub(super) allowed_imports: BTreeSet<String>,
    pub(super) required_modules: BTreeSet<String>,
    pub(super) lake: Option<PathBuf>,
    pub(super) target_module: Option<String>,
    pub(super) lean: PathBuf,
    pub(super) directory: PathBuf,
    pub(super) revision: String,
    pub(super) toolchain: String,
    pub(super) manifest_sha256: String,
    pub(super) timeout_secs: u64,
    pub(super) memory_mb: u32,
    pub(super) threads: u16,
    pub(super) threads_explicit: bool,
    pub(super) mathlib_required: bool,
    pub(super) allow_sorry: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeanPlanWire {
    request: Request,
    source: String,
    signatures: Vec<String>,
    #[serde(default)]
    allowed_imports: Option<BTreeSet<String>>,
    #[serde(default)]
    lake: Option<PathBuf>,
    #[serde(default)]
    target_module: Option<String>,
    lean: PathBuf,
    directory: PathBuf,
    revision: String,
    toolchain: String,
    manifest_sha256: String,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    memory_mb: Option<u32>,
    #[serde(default)]
    threads: Option<u16>,
    #[serde(default)]
    allow_sorry: bool,
}

impl<'de> Deserialize<'de> for LeanPlan {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = LeanPlanWire::deserialize(deserializer)?;
        let imports_known = wire.allowed_imports.is_some();
        let allowed_imports = wire.allowed_imports.unwrap_or_default();
        let imports = allowed_imports.iter().cloned().collect::<Vec<_>>();
        let mathlib_required =
            pm_executor::settings::needs_mathlib(&wire.source, &imports, imports_known);
        let threads_explicit = wire.threads.is_some();
        Ok(Self {
            request: wire.request,
            source: wire.source,
            signatures: wire.signatures,
            allowed_imports,
            required_modules: BTreeSet::new(),
            lake: wire.lake,
            target_module: wire.target_module,
            lean: wire.lean,
            directory: wire.directory,
            revision: wire.revision,
            toolchain: wire.toolchain,
            manifest_sha256: wire.manifest_sha256,
            timeout_secs: wire.timeout_secs.unwrap_or_else(default_lean_timeout),
            memory_mb: wire.memory_mb.unwrap_or(if mathlib_required {
                MATHLIB_LEAN_MEMORY_MB
            } else {
                DEFAULT_LEAN_MEMORY_MB
            }),
            threads: wire.threads.unwrap_or(1),
            threads_explicit,
            mathlib_required,
            allow_sorry: wire.allow_sorry,
        })
    }
}

fn default_lean_timeout() -> u64 {
    DEFAULT_LEAN_TIMEOUT_SECS
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RemoteLeanPayload {
    pub(super) request: Request,
    pub(super) source: String,
    pub(super) signatures: Vec<String>,
    #[serde(default)]
    pub(super) allowed_imports: Option<BTreeSet<String>>,
    #[serde(default)]
    pub(super) required_modules: BTreeSet<String>,
    #[serde(default)]
    pub(super) target_module: Option<String>,
    #[serde(default)]
    pub(super) allow_sorry: bool,
}

#[derive(Debug, Clone)]
pub(super) struct LocalLeanConfig {
    pub(super) lean: PathBuf,
    pub(super) lake: Option<PathBuf>,
    pub(super) directory: PathBuf,
    pub(super) revision: String,
    pub(super) toolchain: String,
    pub(super) manifest_sha256: String,
    pub(super) timeout_secs: u64,
    pub(super) memory_mb: u32,
    pub(super) memory_explicit: bool,
    pub(super) threads: u16,
    pub(super) threads_explicit: bool,
}

impl LocalLeanConfig {
    pub(super) fn build_plan(&self, payload: RemoteLeanPayload) -> LeanPlan {
        let imports_known = payload.allowed_imports.is_some();
        let allowed_imports = payload.allowed_imports.unwrap_or_default();
        let requires_mathlib = pm_executor::settings::needs_mathlib(
            &payload.source,
            &allowed_imports.iter().cloned().collect::<Vec<_>>(),
            imports_known,
        );
        let memory_mb = if requires_mathlib && !self.memory_explicit {
            self.memory_mb.max(MATHLIB_LEAN_MEMORY_MB)
        } else {
            self.memory_mb
        };
        LeanPlan {
            request: payload.request,
            source: payload.source,
            signatures: payload.signatures,
            allowed_imports,
            required_modules: payload.required_modules,
            lake: self.lake.clone(),
            target_module: payload.target_module,
            lean: self.lean.clone(),
            directory: self.directory.clone(),
            revision: self.revision.clone(),
            toolchain: self.toolchain.clone(),
            manifest_sha256: self.manifest_sha256.clone(),
            timeout_secs: self.timeout_secs,
            memory_mb,
            threads: self.threads,
            threads_explicit: self.threads_explicit,
            mathlib_required: requires_mathlib,
            allow_sorry: payload.allow_sorry,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RunnerPlan {
    pub(super) request: Request,
    pub(super) program: PathBuf,
    #[serde(default)]
    pub(super) args: Vec<String>,
    pub(super) input_file: PathBuf,
    #[serde(default = "default_runner_timeout")]
    pub(super) timeout_secs: u64,
    #[serde(default = "default_runner_output_bytes")]
    pub(super) max_output_bytes: usize,
}

fn default_runner_timeout() -> u64 {
    DEFAULT_RUNNER_TIMEOUT_SECS
}

fn default_runner_output_bytes() -> usize {
    DEFAULT_RUNNER_OUTPUT_BYTES
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunnerResult {
    schema_version: u8,
    request_id: String,
    config_sha256: String,
    result_sha256: String,
    outcome: Outcome,
}

pub(super) fn validate_lean_plan(plan: &LeanPlan, request: &Request, cfg: &ServiceConfig) -> bool {
    let Some(lane) = LeanLane::from_scope(&request.capability, &request.environment_id) else {
        return false;
    };
    let modules_bound = plan.required_modules.is_empty()
        || (request.capability == "lean4:l1"
            && cfg.environment.as_deref() == Some(request.environment_id.as_str())
            && plan.required_modules.is_subset(&plan.allowed_imports)
            && plan.required_modules.is_subset(
                &cfg.verified_modules
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
            )
            && cfg.local_lean.as_ref().is_some_and(|local| {
                plan.lean == local.lean
                    && plan.lake == local.lake
                    && plan.directory == local.directory
                    && plan.revision == local.revision
                    && plan.toolchain == local.toolchain
                    && plan.manifest_sha256 == local.manifest_sha256
            }));
    modules_bound
        && plan.request == *request
        && lane.valid_target(plan.target_module.as_deref(), &plan.signatures)
        && (if lane.is_l1_family() {
            cfg.specialized.is_none() && (lane.is_draft() || !plan.allow_sorry)
        } else {
            !plan.allow_sorry && cfg.specialized.as_ref().is_some_and(|s| s.lane == lane)
        })
        && (lane != LeanLane::Closure || cfg.capability.as_deref() == Some("lean4:closure-v1"))
        && cfg
            .capability
            .as_deref()
            .is_none_or(|c| super::capability_matches(c, &request.capability))
        && cfg
            .environment
            .as_deref()
            .is_none_or(|e| e == request.environment_id)
        && is_safe_abs_path(&plan.lean)
        && is_safe_abs_path(&plan.directory)
        && plan.lake.as_deref().is_none_or(is_safe_abs_path)
        && (1..=MAX_LEAN_TIMEOUT_SECS).contains(&plan.timeout_secs)
        && (MIN_LEAN_MEMORY_MB..=MAX_LEAN_MEMORY_MB).contains(&plan.memory_mb)
        && (MIN_LEAN_THREADS..=MAX_LEAN_THREADS).contains(&plan.threads)
        && (!plan.mathlib_required || plan.memory_mb >= MATHLIB_LEAN_MEMORY_MB)
        && hex::encode(Sha256::digest(plan.source.as_bytes())) == request.content_sha256
}

pub(super) fn failure_class_for_non_diag(
    class: Option<ExecutionClass>,
    diagnostic: &str,
) -> FailureClass {
    match class {
        Some(ExecutionClass::ResourceLimit) => {
            if diagnostic.contains("time budget") || diagnostic.contains("deadline exceeded") {
                FailureClass::Timeout
            } else {
                FailureClass::ResourceLimit
            }
        }
        Some(ExecutionClass::Transport) => FailureClass::Timeout,
        _ => FailureClass::Environment,
    }
}

fn detail_from_diagnostic(diag: &str) -> Option<String> {
    let trimmed = diag.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= MAX_DETAIL_LEN {
        return Some(trimmed.to_owned());
    }
    let mut end = MAX_DETAIL_LEN;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    Some(trimmed[..end].to_owned())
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

pub(super) struct DispatchOutcome {
    pub(super) outcome: Outcome,
    pub(super) failure: Option<FailureClass>,
    pub(super) detail: Option<String>,
    pub(super) withdraw_modules: BTreeSet<String>,
}

impl DispatchOutcome {
    pub(super) fn new(
        outcome: Outcome,
        failure: Option<FailureClass>,
        detail: Option<String>,
    ) -> Self {
        Self {
            outcome,
            failure,
            detail,
            withdraw_modules: BTreeSet::new(),
        }
    }

    pub(super) fn env_fault(detail: Option<String>) -> Self {
        Self::new(Outcome::InfraFault, Some(FailureClass::Environment), detail)
    }
}

fn execute_lean(plan: &LeanPlan, cfg: &ServiceConfig, cancel: &AtomicBool) -> DispatchOutcome {
    let verifier = Verifier {
        lean: &plan.lean,
        lake: plan.lake.as_deref(),
        directory: &plan.directory,
        workspace_lock: &plan.directory.join(".workspace.lock"),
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
    };
    let required: Vec<&str> = plan.required_modules.iter().map(String::as_str).collect();
    if let Err((class, withdraw_modules)) = check_required(&verifier, &required, cancel) {
        return DispatchOutcome {
            outcome: Outcome::InfraFault,
            failure: Some(class),
            detail: None,
            withdraw_modules,
        };
    }
    let signatures = plan
        .signatures
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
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
        return match pm_executor::closure::verify(&verifier, &module, &cache_path, cancel) {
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
                Some(failure_class_for_non_diag(
                    result.verdict.execution_class,
                    &result.verdict.diagnostic,
                )),
                detail_from_diagnostic(&result.verdict.diagnostic),
            ),
            Err(_) => DispatchOutcome::env_fault(None),
        };
    }
    if let Some(specialized) = &cfg.specialized {
        let (outcome, failure, detail) =
            specialized.execute(verifier, &module, &plan.request, cancel);
        return DispatchOutcome::new(outcome, failure, detail);
    }
    if plan.allow_sorry {
        let result = verifier.verify_template(&module, cancel);
        let detail = detail_from_diagnostic(&result.diagnostic);
        if result.elaborated && result.guard_ok && result.compiler_checked {
            DispatchOutcome::new(Outcome::Passed, None, None)
        } else if result.execution_class == Some(ExecutionClass::LeanDiag) {
            DispatchOutcome::new(Outcome::Failed, Some(FailureClass::ProofRejected), detail)
        } else {
            let class = failure_class_for_non_diag(result.execution_class, &result.diagnostic);
            DispatchOutcome::new(Outcome::InfraFault, Some(class), detail)
        }
    } else {
        let result = verifier.verify(&module, cancel);
        let detail = detail_from_diagnostic(&result.diagnostic);
        if result.ok && result.guard_ok && result.compiler_checked {
            DispatchOutcome::new(Outcome::Passed, None, None)
        } else if result.counts_toward_job_outcome() {
            if let Err((class, withdraw_modules)) = check_required(&verifier, &required, cancel) {
                DispatchOutcome {
                    outcome: Outcome::InfraFault,
                    failure: Some(class),
                    detail: None,
                    withdraw_modules,
                }
            } else {
                DispatchOutcome::new(Outcome::Failed, Some(FailureClass::ProofRejected), detail)
            }
        } else {
            let class = failure_class_for_non_diag(result.execution_class, &result.diagnostic);
            let withdraw_modules = if class == FailureClass::Environment && result.guard_ok {
                check_required(&verifier, &required, cancel)
                    .err()
                    .map(|(_, missing)| missing)
                    .unwrap_or_default()
            } else {
                BTreeSet::new()
            };
            DispatchOutcome {
                outcome: Outcome::InfraFault,
                failure: Some(class),
                detail,
                withdraw_modules,
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn closure_cache_path() -> Option<PathBuf> {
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
pub(super) fn closure_cache_path() -> Option<PathBuf> {
    None
}

fn verify_input_file_digest(path: &Path, expected_sha256: &str) -> bool {
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !meta.is_file() || meta.len() > MAX_RUNNER_INPUT_BYTES {
        return false;
    }
    let mut hasher = Sha256::new();
    let mut reader = file.take(MAX_RUNNER_INPUT_BYTES + 1);
    let mut total = 0u64;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n as u64;
                if total > MAX_RUNNER_INPUT_BYTES {
                    return false;
                }
                hasher.update(&buf[..n]);
            }
            Err(_) => return false,
        }
    }
    hex::encode(hasher.finalize()) == expected_sha256
}

pub(super) fn validate_runner_plan(
    plan: &RunnerPlan,
    request: &Request,
    cfg: &ServiceConfig,
) -> Option<PathBuf> {
    if request.capability.starts_with("lean4:")
        || !cfg
            .capability
            .as_deref()
            .is_none_or(|c| c == request.capability)
        || !cfg
            .environment
            .as_deref()
            .is_none_or(|e| e == request.environment_id)
        || !is_safe_abs_path(&plan.program)
        || !is_safe_abs_path(&plan.input_file)
        || plan.args.len() > MAX_RUNNER_ARGS
        || !plan
            .args
            .iter()
            .all(|a| a.len() <= MAX_RUNNER_ARG_BYTES && !a.as_bytes().contains(&0))
        || !(1..=MAX_RUNNER_TIMEOUT_SECS).contains(&plan.timeout_secs)
        || !(1024..=MAX_RUNNER_OUTPUT_BYTES).contains(&plan.max_output_bytes)
    {
        return None;
    }
    let canonical_program = fs::canonicalize(&plan.program).ok()?;
    if !fs::metadata(&canonical_program)
        .ok()
        .is_some_and(|m| m.is_file() && m.mode() & 0o111 != 0 && m.mode() & 0o002 == 0)
    {
        return None;
    }
    if !cfg
        .runner_allowlist
        .as_ref()
        .is_some_and(|allowed| allowed.contains(&canonical_program))
    {
        return None;
    }
    if !verify_input_file_digest(&plan.input_file, &request.content_sha256) {
        return None;
    }
    Some(canonical_program)
}

pub(super) fn parse_runner_result(
    bytes: &[u8],
    request: &Request,
) -> (Outcome, Option<FailureClass>) {
    let Ok(parsed) = serde_json::from_slice::<RunnerResult>(bytes) else {
        return (Outcome::InfraFault, Some(FailureClass::Environment));
    };
    if parsed.schema_version != SCHEMA_VERSION
        || parsed.request_id != request.request_id
        || !is_valid_sha256_hex(&parsed.config_sha256)
        || !is_valid_sha256_hex(&parsed.result_sha256)
    {
        return (Outcome::InfraFault, Some(FailureClass::Environment));
    }
    match parsed.outcome {
        Outcome::Passed => (Outcome::Passed, None),
        Outcome::Failed => (Outcome::Failed, Some(FailureClass::ProofRejected)),
        Outcome::InfraFault | Outcome::NotRun => {
            (Outcome::InfraFault, Some(FailureClass::Environment))
        }
    }
}

struct TempWorkDir(PathBuf);

impl TempWorkDir {
    fn create() -> std::io::Result<Self> {
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce)
            .map_err(|_| std::io::Error::other("random generator unavailable"))?;
        let path = env::temp_dir().join(format!("pm-runner-{}", hex::encode(nonce)));
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Keep the leader unreaped until the entire process group has been signalled.
// Reaping the leader first would permit its numerical PID to be reused.
struct RunnerJob(Option<std::process::Child>);

impl RunnerJob {
    fn exited(&self) -> std::io::Result<bool> {
        let Some(child) = self.0.as_ref() else {
            return Ok(true);
        };
        let pid = child.id();
        // SAFETY: waitid initializes `info` on success. Zero initialization handles
        // WNOHANG returning without a waitable child, and WNOWAIT leaves the leader
        // unreaped until finish() kills the entire process group.
        unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            if libc::waitid(
                libc::P_PID,
                pid,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            ) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(info.si_pid() != 0)
        }
    }

    fn finish(&mut self) -> std::io::Result<std::process::ExitStatus> {
        let Some(mut child) = self.0.take() else {
            return Err(std::io::Error::other("child already reaped"));
        };
        let pgid = child.id() as libc::pid_t;
        // SAFETY: process_group(0) created a new group led by this still-unreaped child.
        if pgid > 0 && unsafe { libc::kill(-pgid, libc::SIGKILL) } < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ESRCH) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        }
        child.wait()
    }
}

impl Drop for RunnerJob {
    fn drop(&mut self) {
        if self.0.is_some() {
            let _ = self.finish();
        }
    }
}

pub(super) fn execute_runner(
    plan: &RunnerPlan,
    program: &Path,
    address_space_bytes: u64,
    cancel: &AtomicBool,
) -> (Outcome, Option<FailureClass>) {
    let Ok(job_bytes) = serde_json::to_vec(&plan.request) else {
        return (Outcome::InfraFault, Some(FailureClass::Environment));
    };
    let Ok(workdir) = TempWorkDir::create() else {
        return (Outcome::InfraFault, Some(FailureClass::Environment));
    };
    let mut cmd = Command::new(program);
    cmd.args(&plan.args)
        .current_dir(&workdir.0)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    // SAFETY: the post-fork closure only uses the async-signal-safe getrlimit/setrlimit
    // syscalls and records errno on failure, before any runner code is executed.
    unsafe {
        cmd.pre_exec(move || {
            let mut current = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_AS, &mut current) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let capped = current.rlim_max.min(address_space_bytes);
            let limit = libc::rlimit {
                rlim_cur: capped,
                rlim_max: capped,
            };
            if libc::setrlimit(libc::RLIMIT_AS, &limit) < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(_) => return (Outcome::InfraFault, Some(FailureClass::Environment)),
    };
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let mut job = RunnerJob(Some(child));
    if stdin.is_some_and(|mut pipe| match pipe.write_all(&job_bytes) {
        Ok(()) => false,
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => false,
        Err(_) => true,
    }) {
        let _ = job.finish();
        return (Outcome::InfraFault, Some(FailureClass::Environment));
    }
    let Some(stdout) = stdout else {
        let _ = job.finish();
        return (Outcome::InfraFault, Some(FailureClass::Environment));
    };
    let limit = plan.max_output_bytes;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let ok = stdout.take(limit as u64 + 1).read_to_end(&mut buf).is_ok();
        let _ = tx.send((ok, buf));
    });
    let deadline = Instant::now() + Duration::from_secs(plan.timeout_secs);
    let status = loop {
        if cancel.load(Ordering::Acquire) {
            let _ = job.finish();
            return (Outcome::InfraFault, Some(FailureClass::Environment));
        }
        if Instant::now() >= deadline {
            let _ = job.finish();
            return (Outcome::InfraFault, Some(FailureClass::Timeout));
        }
        match job.exited() {
            Ok(true) => match job.finish() {
                Ok(status) => break status,
                Err(_) => return (Outcome::InfraFault, Some(FailureClass::Environment)),
            },
            Ok(false) => thread::sleep(Duration::from_millis(20)),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                let _ = job.finish();
                return (Outcome::InfraFault, Some(FailureClass::Environment));
            }
        }
    };
    let (read_ok, buf) = loop {
        if cancel.load(Ordering::Acquire) {
            return (Outcome::InfraFault, Some(FailureClass::Environment));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let step = remaining.min(Duration::from_millis(20));
        match rx.recv_timeout(step) {
            Ok(result) => break result,
            Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() < deadline => continue,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return (Outcome::InfraFault, Some(FailureClass::Timeout));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return (Outcome::InfraFault, Some(FailureClass::Environment));
            }
        }
    };
    if !read_ok {
        return (Outcome::InfraFault, Some(FailureClass::Environment));
    }
    if buf.len() > limit {
        return (Outcome::InfraFault, Some(FailureClass::ResourceLimit));
    }
    if !status.success() {
        return (Outcome::InfraFault, Some(FailureClass::Environment));
    }
    parse_runner_result(&buf, &plan.request)
}

pub(super) fn load_plan(spool: &Path, request_id: &str) -> Option<Plan> {
    let path = spool.join(format!(
        "{}.json",
        hex::encode(Sha256::digest(request_id.as_bytes()))
    ));
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_PLAN_BYTES {
        return None;
    }
    let mut data = Vec::new();
    file.take(MAX_PLAN_BYTES + 1).read_to_end(&mut data).ok()?;
    if data.len() as u64 > MAX_PLAN_BYTES {
        return None;
    }
    serde_json::from_slice::<Plan>(&data).ok()
}

pub(super) fn dispatch_plan(
    plan: Plan,
    request: &Request,
    cfg: &ServiceConfig,
    cancel: &AtomicBool,
) -> DispatchOutcome {
    if plan.request() != request {
        return DispatchOutcome::env_fault(None);
    }
    match plan {
        Plan::Lean(p) if validate_lean_plan(&p, request, cfg) => execute_lean(&p, cfg, cancel),
        Plan::Runner(p) => match validate_runner_plan(&p, request, cfg) {
            Some(program) => {
                let (o, f) = execute_runner(&p, &program, cfg.runner_max_mem_bytes, cancel);
                DispatchOutcome::new(o, f, None)
            }
            None => DispatchOutcome::env_fault(None),
        },
        _ => DispatchOutcome::env_fault(None),
    }
}
