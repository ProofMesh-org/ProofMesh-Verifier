//! Production verifier queue worker (`--service` and `--service-once`).
//!
//! The operator pins executable paths and the local baseline. Specialized
//! Lean lanes consume data-only payloads and ignore any same-host plans.
//! Periodic `/v1/renew` keeps leases alive during long Lean or Runner jobs.
mod capacity_keepalive;
mod dispatch_ack;
use dispatch_ack::post_lease_action;
mod http_errors;
mod lanes;
mod modules;
mod plan;
mod retry;
#[cfg(test)]
mod tests;

use self::capacity_keepalive::{
    announce_capacity, parse_capacity_response, spawn_capacity_keepalive, stop_capacity_keepalive,
    CapacityKeepalive, CapacityKeepaliveHandle, CapacityScopeHeaders, CapacityTracker,
    CAPACITY_SEQ_HEADER,
};
use self::http_errors::{
    check_status, classify_complete_error, sleep_interruptible, sleep_probe_cooldown,
    warn_high_lean_threads, CompleteLogSummary,
};

use self::plan::{
    dispatch_plan, is_safe_abs_path, load_plan, DispatchOutcome, LocalLeanConfig,
    LocalRunnerConfig, Plan, RemoteLeanPayload, RemoteRunnerPayload, DEFAULT_LEAN_MEMORY_MB,
    DEFAULT_LEAN_TIMEOUT_SECS, DEFAULT_RUNNER_OUTPUT_BYTES, DEFAULT_RUNNER_TIMEOUT_SECS,
    MAX_LEAN_MEMORY_MB, MAX_LEAN_THREADS, MAX_REMOTE_PAYLOAD_BYTES,
    MAX_REMOTE_RUNNER_PAYLOAD_BYTES, MAX_RUNNER_ARGS, MAX_RUNNER_ARG_BYTES,
    MAX_RUNNER_OUTPUT_BYTES, MAX_RUNNER_TIMEOUT_SECS, MIN_LEAN_MEMORY_MB, MIN_LEAN_THREADS,
    RUNNER_MIN_RESERVATION_BYTES, RUNNER_VM_HEADROOM_BYTES,
};
use self::retry::{transport_error, Retry};
use pm_executor::capacity::{
    AdmissionError, MemoryPressure, MemorySample, ReservationLedger, ResourceBudget, ResourceNeed,
};
use pm_verifier_contract::protocol::{
    is_valid_identifier, is_valid_sha256_hex, ExecutionLease, FailureClass, Outcome, Receipt,
    Request, WorkerTres, COMPILE_MS_HEADER, ELAPSED_MS_HEADER, MEMORY_LIMIT_MB_HEADER,
    PEAK_RSS_KB_HEADER,
};
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env, fmt,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const DEFAULT_POLL_MS: u64 = 1_000;
const MIN_POLL_MS: u64 = 50;
const MAX_POLL_MS: u64 = 60_000;
const DEFAULT_WAIT_SECS: u64 = 20;
const MAX_WAIT_SECS: u64 = 25;
const MAX_RENEW_SECS: u64 = 60;
const DEFAULT_RUNNER_MAX_MEM_BYTES: u64 = 4 << 30;
const MIN_RUNNER_MAX_MEM_BYTES: u64 = 64 << 20;
const MAX_RUNNER_MAX_MEM_BYTES: u64 = 64 << 30;
const DEFAULT_DRAIN_TIMEOUT_SECS: u64 = 750;
const MAX_DRAIN_TIMEOUT_SECS: u64 = 3_600;
const RENEW_HTTP_TIMEOUT_SECS: u64 = 10;
const RENEW_RETRY_CAP_SECS: u64 = 2;
const FORCE_STOP_JOIN_GRACE: Duration = Duration::from_millis(200);
const SHUTDOWN_POLL_STEP: Duration = Duration::from_millis(50);

const RENEW_ACTIVE: u8 = 0;
const RENEW_LOST: u8 = 1;
const RENEW_UNAUTHORIZED: u8 = 2;
const RENEW_CONFLICT_DURING_COMPLETE: u8 = 3;

static DRAIN_REQUESTED: AtomicBool = AtomicBool::new(false);
static FORCE_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigterm(_: libc::c_int) {
    // 1st SIGTERM: request bounded drain (stop claiming, finish active job).
    // 2nd SIGTERM: escalate immediately to force cancellation.
    if DRAIN_REQUESTED.swap(true, Ordering::AcqRel) {
        FORCE_STOP.store(true, Ordering::Release);
    }
}

extern "C" fn handle_sigint(_: libc::c_int) {
    // SIGINT: immediate force cancellation.
    DRAIN_REQUESTED.store(true, Ordering::Release);
    FORCE_STOP.store(true, Ordering::Release);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShutdownPhase {
    Running,
    Draining { deadline: Instant },
    ForceStop,
}

#[derive(Clone)]
struct ShutdownControl {
    #[cfg(test)]
    renew_body_started: Option<mpsc::Sender<()>>,
    #[cfg(test)]
    watchdog_spawn_error: Option<i32>,
    drain_requested: Arc<AtomicBool>,
    force_stop: Arc<AtomicBool>,
    drain_deadline: Arc<Mutex<Option<Instant>>>,
    drain_logged: Arc<AtomicBool>,
    timeout_logged: Arc<AtomicBool>,
    draining_delivered: Arc<AtomicBool>,
    draining_sync_attempted: Arc<AtomicBool>,
    drain_timeout: Duration,
    use_process_signals: bool,
}

impl ShutdownControl {
    fn new(drain_timeout: Duration, use_process_signals: bool) -> Self {
        Self {
            #[cfg(test)]
            renew_body_started: None,
            #[cfg(test)]
            watchdog_spawn_error: None,
            drain_requested: Arc::new(AtomicBool::new(false)),
            force_stop: Arc::new(AtomicBool::new(false)),
            drain_deadline: Arc::new(Mutex::new(None)),
            drain_logged: Arc::new(AtomicBool::new(false)),
            timeout_logged: Arc::new(AtomicBool::new(false)),
            draining_delivered: Arc::new(AtomicBool::new(false)),
            draining_sync_attempted: Arc::new(AtomicBool::new(false)),
            drain_timeout,
            use_process_signals,
        }
    }

    fn is_force_stopped(&self) -> bool {
        (self.use_process_signals && FORCE_STOP.load(Ordering::Acquire))
            || self.force_stop.load(Ordering::Acquire)
    }

    fn is_draining(&self) -> bool {
        (self.use_process_signals && DRAIN_REQUESTED.load(Ordering::Acquire))
            || self.drain_requested.load(Ordering::Acquire)
    }

    fn phase(&self) -> ShutdownPhase {
        if self.is_force_stopped() {
            return ShutdownPhase::ForceStop;
        }
        if self.is_draining() {
            let mut slot = self
                .drain_deadline
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let deadline = *slot.get_or_insert_with(|| Instant::now() + self.drain_timeout);
            drop(slot);
            if !self.drain_logged.swap(true, Ordering::AcqRel) {
                eprintln!(
                    "verifier service: drain requested; stopping new claims (timeout={}s)",
                    self.drain_timeout.as_secs()
                );
            }
            if Instant::now() >= deadline {
                self.force_stop.store(true, Ordering::Release);
                if !self.timeout_logged.swap(true, Ordering::AcqRel) {
                    eprintln!(
                        "verifier service: drain timeout reached; cancelling in-flight execution"
                    );
                }
                return ShutdownPhase::ForceStop;
            }
            return ShutdownPhase::Draining { deadline };
        }
        ShutdownPhase::Running
    }

    fn is_draining_delivered(&self) -> bool {
        self.draining_delivered.load(Ordering::Acquire)
    }

    fn mark_draining_delivered(&self) {
        self.draining_delivered.store(true, Ordering::Release);
    }

    fn mark_draining_sync_attempted(&self) -> bool {
        !self.draining_sync_attempted.swap(true, Ordering::AcqRel)
    }

    #[cfg(test)]
    fn request_drain(&self) {
        self.drain_requested.store(true, Ordering::Release);
    }

    #[cfg(test)]
    fn request_force_stop(&self) {
        self.drain_requested.store(true, Ordering::Release);
        self.force_stop.store(true, Ordering::Release);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    Config(&'static str),
    Unavailable(&'static str),
    WatchdogUnavailable(std::io::ErrorKind),
    Signal,
    Transport,
    Disconnected,
    RetryAfter(u16, Duration),
    Unauthorized,
    HttpStatus(u16),
    ProbeFailed { cooldown_secs: Option<u64> },
    Decode(&'static str),
    LeaseBinding,
    LeaseLost,
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(msg) => write!(f, "verifier service config error: {msg}"),
            Self::Unavailable(msg) => write!(f, "verifier service temporarily unavailable: {msg}"),
            Self::WatchdogUnavailable(kind) => {
                write!(
                    f,
                    "verifier service error: could not start lease watchdog ({kind})"
                )
            }
            Self::Signal => write!(
                f,
                "verifier service error: failed to install signal handler"
            ),
            Self::RetryAfter(code, delay) => write!(
                f,
                "verifier service error: HTTP {code}, retry after {delay:?}"
            ),
            Self::Disconnected => write!(
                f,
                "verifier service error: connection refused, reset or truncated"
            ),
            Self::Transport => write!(f, "verifier service error: transport failure"),
            Self::Unauthorized => write!(f, "verifier service error: authentication rejected"),
            Self::HttpStatus(code) => write!(f, "verifier service error: HTTP status {code}"),
            Self::ProbeFailed { .. } => write!(f, "verifier service error: admission probe failed"),
            Self::Decode(msg) => write!(f, "verifier service error: invalid response ({msg})"),
            Self::LeaseBinding => write!(f, "verifier service error: lease binding mismatch"),
            Self::LeaseLost => write!(f, "verifier service error: lease lost during execution"),
        }
    }
}

impl std::error::Error for ServiceError {}

impl ServiceError {
    fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::WatchdogUnavailable(_)
                | Self::Transport
                | Self::Disconnected
                | Self::RetryAfter(..)
                | Self::HttpStatus(429 | 500..=599)
        )
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub url: Option<String>,
    pub plans: Option<PathBuf>,
    pub worker_id: Option<String>,
    pub display_name: Option<String>,
    pub capability: Option<String>,
    pub environment: Option<String>,
    pub poll_ms: Option<u64>,
    pub renew_secs: Option<u64>,
    pub drain_timeout_secs: Option<u64>,
}

impl Options {
    pub fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, ServiceError> {
        let mut options = Self::default();
        let mut seen = BTreeSet::new();
        while let Some(flag) = args.next() {
            if !seen.insert(flag.clone()) {
                return Err(ServiceError::Config("duplicate CLI flag"));
            }
            let value = args
                .next()
                .filter(|s| !s.starts_with('-') && (!s.is_empty() || flag == "--display-name"))
                .ok_or(ServiceError::Config("missing or invalid flag value"))?;
            match flag.as_str() {
                "--url" => options.url = Some(value),
                "--plans" => options.plans = Some(PathBuf::from(value)),
                "--worker-id" => options.worker_id = Some(value),
                "--display-name" => options.display_name = Some(value),
                "--capability" => options.capability = Some(value),
                "--environment" => options.environment = Some(value),
                "--poll-ms" => {
                    let ms = value
                        .parse::<u64>()
                        .map_err(|_| ServiceError::Config("invalid --poll-ms"))?;
                    options.poll_ms = Some(ms);
                }
                "--renew-secs" => {
                    let secs = value
                        .parse::<u64>()
                        .map_err(|_| ServiceError::Config("invalid --renew-secs"))?;
                    options.renew_secs = Some(secs);
                }
                "--drain-timeout-secs" => {
                    let secs = value
                        .parse::<u64>()
                        .map_err(|_| ServiceError::Config("invalid --drain-timeout-secs"))?;
                    options.drain_timeout_secs = Some(secs);
                }
                _ => return Err(ServiceError::Config("unknown service CLI flag")),
            }
        }
        Ok(options)
    }
}

struct ServiceConfig {
    base: reqwest::Url,
    token: String,
    worker_id: String,
    display_name_header: Mutex<Option<String>>,
    capability: Option<String>,
    environment: Option<String>,
    plans: Option<PathBuf>,
    local_lean: Option<LocalLeanConfig>,
    local_runner: Option<LocalRunnerConfig>,
    workspace_lock: Option<PathBuf>,
    sandbox: pm_executor::SandboxPolicy,
    verified_modules: std::sync::Mutex<BTreeSet<String>>,
    pending_modules: Mutex<Vec<String>>,
    specialized: Option<lanes::Specialized>,
    poll_interval: Duration,
    wait_secs: u64,
    renew_interval: Option<Duration>,
    drain_timeout: Duration,
    runner_allowlist: Option<BTreeSet<PathBuf>>,
    runner_max_mem_bytes: u64,
    heartbeat_file: PathBuf,
    config_id: String,
    mathlib: bool,
    pub(super) proc_path: PathBuf,
    pub(super) cgroups_path: PathBuf,
    pub(super) pressure: Arc<Mutex<MemoryPressure>>,
    max_concurrency: u16,
    pub(super) ledger: ReservationLedger,
    capacity_tracker: CapacityTracker,
}

impl ServiceConfig {
    fn load(options: Options) -> Result<Self, ServiceError> {
        let raw_url = match options.url {
            Some(v) => v,
            None => env::var("PM_VERIFY_URL")
                .map_err(|_| ServiceError::Config("missing PM_VERIFY_URL"))?,
        };
        let base = reqwest::Url::parse(&raw_url)
            .map_err(|_| ServiceError::Config("invalid verifier URL"))?;
        if !(base.scheme() == "https"
            || (base.scheme() == "http" && matches!(base.host_str(), Some("127.0.0.1" | "[::1]"))))
            || base.path() != "/"
            || base.query().is_some()
            || base.fragment().is_some()
            || !base.username().is_empty()
            || base.password().is_some()
        {
            return Err(ServiceError::Config("invalid verifier origin"));
        }

        let token = load_worker_token()?;
        let display_name = match options.display_name {
            Some(v) => Some(v),
            None => match env::var("PM_VERIFY_DISPLAY_NAME") {
                Ok(v) => Some(v),
                Err(env::VarError::NotPresent) => None,
                Err(env::VarError::NotUnicode(_)) => {
                    return Err(ServiceError::Config("non-UTF-8 env var"))
                }
            },
        };
        let display_name_header = if token.starts_with("pmt_") {
            display_name.map(|v| encode_display_name_header(&v))
        } else {
            None
        };

        let worker_id = resolve_worker_id(
            &token,
            options.worker_id,
            optional_env_var("PM_VERIFY_WORKER_ID")?,
        )?;

        let capability = match options.capability {
            Some(v) => Some(v),
            None => optional_env_var("PM_VERIFY_CAPABILITY")?,
        };
        if !capability.as_deref().is_none_or(is_valid_identifier) {
            return Err(ServiceError::Config("invalid capability"));
        }

        let environment = match options.environment {
            Some(v) => Some(v),
            None => optional_env_var("PM_VERIFY_ENVIRONMENT")?,
        };
        if !environment.as_deref().is_none_or(is_valid_identifier) {
            return Err(ServiceError::Config("invalid environment"));
        }

        let plans = match options.plans {
            Some(p) => Some(p),
            None => env::var_os("PM_VERIFY_PLANS")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
        };
        if let Some(ref dir) = plans {
            if !is_safe_abs_path(dir) || !dir.is_dir() {
                return Err(ServiceError::Config("absolute plans directory required"));
            }
        }
        let local_lean = parse_local_lean_config(optional_env_var)?;
        if let Some(ref local) = local_lean {
            pm_executor::TrustedBaseline {
                lean_toolchain: &local.toolchain,
                lake_manifest_sha256: &local.manifest_sha256,
                project_revision: &local.revision,
            }
            .validate_deployed(&local.directory)
            .map_err(ServiceError::Config)?;
        }
        let configured_modules =
            modules::parse(optional_env_var("PM_VERIFY_LEAN_MODULES")?.as_deref())?;
        if !configured_modules.is_empty() {
            if capability.as_deref() != Some("lean4:l1") || environment.is_none() {
                return Err(ServiceError::Config(
                    "PM_VERIFY_LEAN_MODULES requires an explicit lean4:l1 environment",
                ));
            }
            if plans.is_some() || local_lean.is_none() {
                return Err(ServiceError::Config(
                    "PM_VERIFY_LEAN_MODULES requires a local Lean baseline without plans",
                ));
            }
        }
        let specialized = lanes::Specialized::load(
            capability.as_deref(),
            environment.as_deref(),
            local_lean.as_ref(),
            optional_env_var,
        )?;
        let is_build_lane = specialized.as_ref().is_some_and(|s| s.lane.is_build());
        let workspace_lock =
            parse_workspace_lock(optional_env_var("PM_VERIFY_WORKSPACE_LOCK")?, is_build_lane)?;
        let runner_allowlist = parse_runner_allowlist_env(env::var("PM_VERIFY_RUNNER_ALLOWLIST"))?;
        let runner_max_mem_bytes =
            parse_runner_max_mem_bytes(optional_env_var("PM_VERIFY_RUNNER_MAX_MEM_BYTES")?)?;
        let local_runner = parse_local_runner_config(optional_env_var, runner_allowlist.as_ref())?;
        if local_runner.is_some()
            && capability
                .as_deref()
                .is_some_and(|cap| cap.starts_with("lean4:"))
        {
            return Err(ServiceError::Config(
                "PM_VERIFY_RUNNER_BIN cannot be used with a lean4:* capability",
            ));
        }
        let sandbox_mode = parse_sandbox_mode(optional_env_var("PM_VERIFY_SANDBOX")?.as_deref())?;
        let sandbox = resolve_sandbox_policy(sandbox_mode)?;
        if plans.is_none() && local_lean.is_none() && local_runner.is_none() {
            return Err(ServiceError::Config(
                "PM_VERIFY_PLANS, PM_VERIFY_LEAN_*, or PM_VERIFY_RUNNER_BIN baseline required",
            ));
        }

        let poll_ms = match options.poll_ms {
            Some(ms) => ms,
            None => match optional_env_var("PM_VERIFY_POLL_MS")? {
                Some(raw) => raw
                    .parse::<u64>()
                    .map_err(|_| ServiceError::Config("invalid PM_VERIFY_POLL_MS"))?,
                None => DEFAULT_POLL_MS,
            },
        };
        if !(MIN_POLL_MS..=MAX_POLL_MS).contains(&poll_ms) {
            return Err(ServiceError::Config(
                "poll_ms out of allowed range [50, 60000]",
            ));
        }

        let renew_secs = match options.renew_secs {
            Some(secs) => Some(secs),
            None => match optional_env_var("PM_VERIFY_RENEW_SECS")? {
                Some(raw) => Some(
                    raw.parse::<u64>()
                        .map_err(|_| ServiceError::Config("invalid PM_VERIFY_RENEW_SECS"))?,
                ),
                None => None,
            },
        };
        if renew_secs.is_some_and(|secs| !(1..=MAX_RENEW_SECS).contains(&secs)) {
            return Err(ServiceError::Config(
                "renew_secs out of allowed range [1, 60]",
            ));
        }

        let wait_secs = match optional_env_var("PM_VERIFY_WAIT_SECS")? {
            Some(raw) => raw
                .parse::<u64>()
                .map_err(|_| ServiceError::Config("invalid PM_VERIFY_WAIT_SECS"))?,
            None => DEFAULT_WAIT_SECS,
        };
        if wait_secs > MAX_WAIT_SECS {
            return Err(ServiceError::Config(
                "PM_VERIFY_WAIT_SECS out of allowed range [0, 25]",
            ));
        }
        let drain_timeout = parse_drain_timeout_secs(
            options.drain_timeout_secs,
            optional_env_var("PM_VERIFY_DRAIN_TIMEOUT_SECS")?,
        )?;
        let max_concurrency =
            pm_executor::resources::max_concurrency_limit().map_err(ServiceError::Config)?;

        let heartbeat_file = crate::resolve_heartbeat_path();
        if !is_safe_abs_path(&heartbeat_file) {
            return Err(ServiceError::Config("absolute heartbeat path required"));
        }

        let mathlib = local_runner.is_none()
            && capability
                .as_deref()
                .is_none_or(|cap| cap.starts_with("lean4:"))
            && local_lean.as_ref().is_none_or(|lean| {
                !lean.memory_explicit || lean.memory_mb >= plan::MATHLIB_LEAN_MEMORY_MB
            });
        let config_id = service_config_id(
            &worker_id,
            capability.as_deref(),
            environment.as_deref(),
            &local_lean,
            &local_runner,
            runner_max_mem_bytes,
        );
        let (budget, _memory_sample) = pm_executor::resources::sample_budget_with_limit(
            Path::new("/proc"),
            Path::new("/sys/fs/cgroup"),
            local_lean.as_ref().map_or(1, |lean| lean.threads),
            max_concurrency,
        );
        if let Some(lean) = &local_lean {
            if lean.threads_explicit && budget.cpu_millis > 0 {
                slot_lean_threads(Some(lean.threads), budget).map_err(|_| {
                    ServiceError::Config("PM_VERIFY_LEAN_THREADS exceeds per-slot CPU budget")
                })?;
            }
            eprintln!(
                "Lean configuration: memory={} MiB ({}), threads={}, timeout={}s",
                lean.memory_mb,
                if lean.memory_explicit {
                    "explicit"
                } else {
                    "default"
                },
                if lean.threads_explicit {
                    lean.threads.to_string()
                } else {
                    "auto".into()
                },
                lean.timeout_secs
            );
            warn_high_lean_threads(lean.threads, lean.threads_explicit);
        }
        eprintln!(
            "Worker budget: {} millicores, {} bytes, {} execution slots; shared RSS attribution unavailable",
            budget.cpu_millis,
            budget.memory_bytes,
            budget.slots
        );
        let ledger = ReservationLedger::new(budget);
        Ok(Self {
            base,
            token,
            worker_id,
            display_name_header: Mutex::new(display_name_header),
            capability,
            environment,
            plans,
            local_lean,
            local_runner,
            workspace_lock,
            sandbox,
            verified_modules: std::sync::Mutex::new(BTreeSet::new()),
            pending_modules: Mutex::new(configured_modules.into_iter().collect()),
            specialized,
            poll_interval: Duration::from_millis(poll_ms),
            wait_secs,
            renew_interval: renew_secs.map(Duration::from_secs),
            drain_timeout,
            runner_allowlist,
            runner_max_mem_bytes,
            heartbeat_file,
            config_id,
            mathlib,
            max_concurrency,
            proc_path: PathBuf::from("/proc"),
            cgroups_path: PathBuf::from("/sys/fs/cgroup"),
            pressure: Arc::new(Mutex::new(MemoryPressure::default())),
            ledger,
            capacity_tracker: CapacityTracker::default(),
        })
    }
}

fn resolve_worker_id(
    token: &str,
    cli_worker_id: Option<String>,
    env_worker_id: Option<String>,
) -> Result<String, ServiceError> {
    let explicit = cli_worker_id.or(env_worker_id);
    let worker_id = if token.starts_with("pmt_") {
        let digest = hex::encode(Sha256::digest(token.as_bytes()));
        let derived = format!("draft-{}", &digest[..12]);
        if let Some(supplied) = explicit {
            if supplied != derived {
                return Err(ServiceError::Config(
                    "PM_VERIFY_WORKER_ID / --worker-id does not match PAT-derived identity; leave unset for pmt_* PATs (or re-run installer after PAT rotation) and use PM_VERIFY_DISPLAY_NAME / --display-name for labels",
                ));
            }
        }
        derived
    } else {
        explicit.ok_or(ServiceError::Config("missing PM_VERIFY_WORKER_ID"))?
    };
    if !is_valid_identifier(&worker_id) {
        return Err(ServiceError::Config("invalid worker_id"));
    }
    Ok(worker_id)
}

fn encode_display_name_header(value: &str) -> String {
    let filtered: String = value.chars().filter(|c| !c.is_control()).collect();
    let cleaned: String = filtered.trim().chars().take(64).collect();
    if cleaned.is_empty() {
        "-".to_owned()
    } else {
        hex::encode(cleaned.as_bytes())
    }
}

fn service_config_id(
    worker_id: &str,
    capability: Option<&str>,
    environment: Option<&str>,
    lean: &Option<LocalLeanConfig>,
    runner: &Option<LocalRunnerConfig>,
    runner_max_mem_bytes: u64,
) -> String {
    let mut hash = Sha256::new();
    // Re-evaluate exclusions made before local-plan retries, comment-aware
    // import admission, and canonical runner-v1 CLI config pinning.
    hash.update(b"proofmesh-worker-capacity-v3\0");
    for value in [
        worker_id,
        capability.unwrap_or(""),
        environment.unwrap_or(""),
    ] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value.as_bytes());
    }
    hash.update(runner_max_mem_bytes.to_be_bytes());
    if let Some(lean) = lean {
        hash.update([lean.memory_explicit as u8, lean.threads_explicit as u8]);
        hash.update(lean.memory_mb.to_be_bytes());
        hash.update(lean.threads.to_be_bytes());
        hash.update(lean.timeout_secs.to_be_bytes());
        hash.update(lean.toolchain.as_bytes());
        hash.update(lean.manifest_sha256.as_bytes());
    }
    if let Some(runner) = runner {
        hash.update([1u8]);
        let prog = runner.program.as_os_str().as_encoded_bytes();
        hash.update((prog.len() as u64).to_be_bytes());
        hash.update(prog);
        hash.update((runner.args.len() as u64).to_be_bytes());
        for arg in &runner.args {
            hash.update((arg.len() as u64).to_be_bytes());
            hash.update(arg.as_bytes());
        }
        hash.update(runner.timeout_secs.to_be_bytes());
        hash.update((runner.max_output_bytes as u64).to_be_bytes());
    } else {
        hash.update([0u8]);
    }
    hex::encode(hash.finalize())
}

fn load_worker_token() -> Result<String, ServiceError> {
    load_worker_token_from(
        optional_env_var("PM_VERIFY_WORKER_TOKEN")?,
        optional_env_var("PM_VERIFY_WORKER_TOKEN_FILE")?,
    )
}

fn load_worker_token_from(
    token_env: Option<String>,
    file_env: Option<String>,
) -> Result<String, ServiceError> {
    let raw = match token_env {
        Some(val) => val,
        None => {
            let path_raw = file_env.ok_or(ServiceError::Config(
                "missing or invalid PM_VERIFY_WORKER_TOKEN",
            ))?;
            let path = PathBuf::from(path_raw);
            if !is_safe_abs_path(&path) {
                return Err(ServiceError::Config(
                    "PM_VERIFY_WORKER_TOKEN_FILE must be an absolute path",
                ));
            }
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path)
                .map_err(|_| ServiceError::Config("failed to read PM_VERIFY_WORKER_TOKEN_FILE"))?;
            if !file.metadata().is_ok_and(|m| m.is_file()) {
                return Err(ServiceError::Config(
                    "PM_VERIFY_WORKER_TOKEN_FILE must be a regular file",
                ));
            }
            let mut text = String::new();
            file.take(4097)
                .read_to_string(&mut text)
                .map_err(|_| ServiceError::Config("failed to read PM_VERIFY_WORKER_TOKEN_FILE"))?;
            text.trim().to_owned()
        }
    };
    if raw.len() >= 32 && raw.bytes().all(|b| b.is_ascii_graphic()) {
        Ok(raw)
    } else {
        Err(ServiceError::Config(
            "missing or invalid PM_VERIFY_WORKER_TOKEN",
        ))
    }
}

fn parse_drain_timeout_secs(
    cli: Option<u64>,
    env_val: Option<String>,
) -> Result<Duration, ServiceError> {
    let secs = match cli {
        Some(secs) => secs,
        None => match env_val {
            Some(raw) => raw
                .parse::<u64>()
                .map_err(|_| ServiceError::Config("invalid PM_VERIFY_DRAIN_TIMEOUT_SECS"))?,
            None => DEFAULT_DRAIN_TIMEOUT_SECS,
        },
    };
    if secs > MAX_DRAIN_TIMEOUT_SECS {
        return Err(ServiceError::Config(
            "drain_timeout_secs out of allowed range [0, 3600]",
        ));
    }
    Ok(Duration::from_secs(secs))
}

fn optional_env_var(name: &'static str) -> Result<Option<String>, ServiceError> {
    match env::var(name) {
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(ServiceError::Config("non-UTF-8 env var")),
        Ok(v) if v.is_empty() => Ok(None),
        Ok(v) => Ok(Some(v)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SandboxMode {
    Auto,
    Bwrap,
    External,
    UnsafeNone,
}

fn parse_sandbox_mode(raw: Option<&str>) -> Result<SandboxMode, ServiceError> {
    match raw {
        None | Some("auto") => Ok(SandboxMode::Auto),
        Some("bwrap") => Ok(SandboxMode::Bwrap),
        Some("external") => Ok(SandboxMode::External),
        Some("unsafe-none") => Ok(SandboxMode::UnsafeNone),
        Some(_) => Err(ServiceError::Config(
            "invalid PM_VERIFY_SANDBOX (expected auto|bwrap|external|unsafe-none)",
        )),
    }
}

fn resolve_sandbox_policy_with(
    mode: SandboxMode,
    external_isolated: bool,
    bwrap_probe: impl FnOnce() -> Result<PathBuf, String>,
) -> Result<pm_executor::SandboxPolicy, ServiceError> {
    match mode {
        SandboxMode::Auto => {
            if external_isolated {
                return Ok(pm_executor::SandboxPolicy::Direct {
                    readonly_stdin: true,
                });
            }
            match bwrap_probe() {
                Ok(bwrap_bin) => Ok(pm_executor::SandboxPolicy::Bubblewrap {
                    bwrap_bin,
                    readonly_stdin: true,
                }),
                Err(reason) => {
                    eprintln!(
                        concat!(
                            "verifier service error: PM_VERIFY_SANDBOX=auto fail-closed: ",
                            "no external isolation detected and bwrap probe failed ({})"
                        ),
                        reason
                    );
                    Err(ServiceError::Config(concat!(
                        "no OS sandbox available (container/systemd external isolation or ",
                        "working bwrap required; set PM_VERIFY_SANDBOX=unsafe-none only for ",
                        "trusted local testing)"
                    )))
                }
            }
        }
        SandboxMode::Bwrap => match bwrap_probe() {
            Ok(bwrap_bin) => Ok(pm_executor::SandboxPolicy::Bubblewrap {
                bwrap_bin,
                readonly_stdin: true,
            }),
            Err(reason) => {
                eprintln!("verifier service error: PM_VERIFY_SANDBOX=bwrap failed: {reason}");
                Err(ServiceError::Config(
                    "PM_VERIFY_SANDBOX=bwrap requires a working bwrap binary",
                ))
            }
        },
        SandboxMode::External => {
            if external_isolated {
                Ok(pm_executor::SandboxPolicy::Direct {
                    readonly_stdin: true,
                })
            } else {
                Err(ServiceError::Config(concat!(
                    "PM_VERIFY_SANDBOX=external requires external isolation ",
                    "(NoNewPrivs=1, zero CapEff, and container or zero CapBnd)"
                )))
            }
        }
        SandboxMode::UnsafeNone => {
            eprintln!(concat!(
                "verifier service warning: PM_VERIFY_SANDBOX=unsafe-none selected; ",
                "running without container/bwrap isolation"
            ));
            Ok(pm_executor::SandboxPolicy::Direct {
                readonly_stdin: false,
            })
        }
    }
}

fn resolve_sandbox_policy(mode: SandboxMode) -> Result<pm_executor::SandboxPolicy, ServiceError> {
    let external = pm_executor::detect_external_isolation();
    resolve_sandbox_policy_with(mode, external, || {
        let bin = pm_executor::default_bwrap_path().ok_or_else(|| {
            "bwrap binary not found in /usr/bin, /bin, or /usr/local/bin".to_owned()
        })?;
        pm_executor::probe_bwrap(&bin)?;
        Ok(bin)
    })
}

fn parse_workspace_lock(
    raw: Option<String>,
    is_build_lane: bool,
) -> Result<Option<PathBuf>, ServiceError> {
    let Some(val) = raw else {
        return Ok(None);
    };
    if is_build_lane {
        return Err(ServiceError::Config(
            "PM_VERIFY_WORKSPACE_LOCK is not allowed on build lanes",
        ));
    }
    let path = PathBuf::from(val);
    if !is_safe_abs_path(&path) {
        return Err(ServiceError::Config(
            "PM_VERIFY_WORKSPACE_LOCK must be an absolute path without parent traversal",
        ));
    }
    if path.file_name().is_none() || path.parent().is_none_or(|p| !p.is_dir()) {
        return Err(ServiceError::Config(
            "PM_VERIFY_WORKSPACE_LOCK must point inside an existing directory",
        ));
    }
    Ok(Some(path))
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_local_lean_config(
    mut get: impl FnMut(&'static str) -> Result<Option<String>, ServiceError>,
) -> Result<Option<LocalLeanConfig>, ServiceError> {
    let lean = get("PM_VERIFY_LEAN_BIN")?;
    let lake = get("PM_VERIFY_LAKE_BIN")?;
    let directory = get("PM_VERIFY_LEAN_DIR")?;
    let toolchain = get("PM_VERIFY_LEAN_TOOLCHAIN")?;
    let manifest_sha256 = get("PM_VERIFY_LAKE_MANIFEST_SHA256")?;
    let revision = get("PM_VERIFY_PROJECT_REVISION")?;
    let timeout_raw = get("PM_VERIFY_LEAN_TIMEOUT_SECS")?;
    let memory_raw = get("PM_VERIFY_LEAN_MEMORY_MB")?;
    let threads_raw = get("PM_VERIFY_LEAN_THREADS")?;

    let any = [
        &lean,
        &lake,
        &directory,
        &toolchain,
        &manifest_sha256,
        &revision,
        &timeout_raw,
        &memory_raw,
        &threads_raw,
    ]
    .iter()
    .any(|v| v.is_some());
    if !any {
        return Ok(None);
    }

    let lean = PathBuf::from(lean.ok_or(ServiceError::Config("missing PM_VERIFY_LEAN_BIN"))?);
    let lake = lake.map(PathBuf::from);
    let directory =
        PathBuf::from(directory.ok_or(ServiceError::Config("missing PM_VERIFY_LEAN_DIR"))?);
    let toolchain = toolchain.ok_or(ServiceError::Config("missing PM_VERIFY_LEAN_TOOLCHAIN"))?;
    let manifest_sha256 = manifest_sha256.ok_or(ServiceError::Config(
        "missing PM_VERIFY_LAKE_MANIFEST_SHA256",
    ))?;
    let revision = revision.ok_or(ServiceError::Config("missing PM_VERIFY_PROJECT_REVISION"))?;

    if !is_safe_abs_path(&lean)
        || !is_safe_abs_path(&directory)
        || !directory.is_dir()
        || !lake.as_deref().is_none_or(is_safe_abs_path)
    {
        return Err(ServiceError::Config("invalid local lean path"));
    }
    if !is_valid_sha256_hex(&manifest_sha256) || !is_lower_hex(&revision, 40) {
        return Err(ServiceError::Config("invalid local lean baseline digest"));
    }
    let timeout_secs = match timeout_raw {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| ServiceError::Config("invalid PM_VERIFY_LEAN_TIMEOUT_SECS"))?,
        None => DEFAULT_LEAN_TIMEOUT_SECS,
    };
    if !(1..=600).contains(&timeout_secs) {
        return Err(ServiceError::Config(
            "PM_VERIFY_LEAN_TIMEOUT_SECS out of allowed range [1, 600]",
        ));
    }
    let memory_explicit = memory_raw.is_some();
    let memory_mb = match memory_raw {
        Some(raw) => raw
            .parse::<u32>()
            .map_err(|_| ServiceError::Config("invalid PM_VERIFY_LEAN_MEMORY_MB"))?,
        None => DEFAULT_LEAN_MEMORY_MB,
    };
    if !(MIN_LEAN_MEMORY_MB..=MAX_LEAN_MEMORY_MB).contains(&memory_mb) {
        return Err(ServiceError::Config(
            "PM_VERIFY_LEAN_MEMORY_MB out of allowed range",
        ));
    }
    let threads_explicit = threads_raw.is_some();
    let threads = match threads_raw {
        Some(raw) => raw
            .parse::<u16>()
            .map_err(|_| ServiceError::Config("invalid PM_VERIFY_LEAN_THREADS"))?,
        None => 1,
    };
    if !(MIN_LEAN_THREADS..=MAX_LEAN_THREADS).contains(&threads) {
        return Err(ServiceError::Config(
            "PM_VERIFY_LEAN_THREADS out of allowed range",
        ));
    }

    Ok(Some(LocalLeanConfig {
        lean,
        lake,
        directory,
        revision,
        toolchain,
        manifest_sha256,
        timeout_secs,
        memory_mb,
        memory_explicit,
        threads,
        threads_explicit,
    }))
}

fn parse_local_runner_config(
    mut get: impl FnMut(&'static str) -> Result<Option<String>, ServiceError>,
    allowlist: Option<&BTreeSet<PathBuf>>,
) -> Result<Option<LocalRunnerConfig>, ServiceError> {
    let bin = get("PM_VERIFY_RUNNER_BIN")?;
    let args_raw = get("PM_VERIFY_RUNNER_ARGS")?;
    let timeout_raw = get("PM_VERIFY_RUNNER_TIMEOUT_SECS")?;
    let output_raw = get("PM_VERIFY_RUNNER_OUTPUT_BYTES")?;

    let any = [&bin, &args_raw, &timeout_raw, &output_raw]
        .iter()
        .any(|v| v.is_some());
    if !any {
        return Ok(None);
    }

    let raw_bin = bin.ok_or(ServiceError::Config("missing PM_VERIFY_RUNNER_BIN"))?;
    let path = PathBuf::from(raw_bin);
    if !is_safe_abs_path(&path) {
        return Err(ServiceError::Config(
            "PM_VERIFY_RUNNER_BIN must be an absolute path without parent traversal",
        ));
    }
    let canonical = fs::canonicalize(&path)
        .map_err(|_| ServiceError::Config("PM_VERIFY_RUNNER_BIN cannot be resolved"))?;
    if !fs::metadata(&canonical)
        .ok()
        .is_some_and(|m| m.is_file() && m.mode() & 0o111 != 0 && m.mode() & 0o002 == 0)
    {
        return Err(ServiceError::Config(
            "PM_VERIFY_RUNNER_BIN must be a non-world-writable executable regular file",
        ));
    }
    if !allowlist.is_some_and(|allowed| allowed.contains(&canonical)) {
        return Err(ServiceError::Config(
            "PM_VERIFY_RUNNER_BIN must be listed in PM_VERIFY_RUNNER_ALLOWLIST",
        ));
    }

    let args = match args_raw {
        None => Vec::new(),
        Some(raw) => {
            let parsed: Vec<String> = serde_json::from_str(&raw).map_err(|_| {
                ServiceError::Config("PM_VERIFY_RUNNER_ARGS must be a JSON string array")
            })?;
            if parsed.len() > MAX_RUNNER_ARGS
                || !parsed
                    .iter()
                    .all(|a| a.len() <= MAX_RUNNER_ARG_BYTES && !a.as_bytes().contains(&0))
            {
                return Err(ServiceError::Config("invalid PM_VERIFY_RUNNER_ARGS"));
            }
            parsed
        }
    };

    let timeout_secs = match timeout_raw {
        None => DEFAULT_RUNNER_TIMEOUT_SECS,
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| ServiceError::Config("invalid PM_VERIFY_RUNNER_TIMEOUT_SECS"))?,
    };
    if !(1..=MAX_RUNNER_TIMEOUT_SECS).contains(&timeout_secs) {
        return Err(ServiceError::Config(
            "PM_VERIFY_RUNNER_TIMEOUT_SECS out of allowed range [1, 600]",
        ));
    }

    let max_output_bytes = match output_raw {
        None => DEFAULT_RUNNER_OUTPUT_BYTES,
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| ServiceError::Config("invalid PM_VERIFY_RUNNER_OUTPUT_BYTES"))?,
    };
    if !(1024..=MAX_RUNNER_OUTPUT_BYTES).contains(&max_output_bytes) {
        return Err(ServiceError::Config(
            "PM_VERIFY_RUNNER_OUTPUT_BYTES out of allowed range [1024, 262144]",
        ));
    }

    Ok(Some(LocalRunnerConfig {
        program: canonical,
        args,
        timeout_secs,
        max_output_bytes,
    }))
}

fn parse_runner_allowlist_env(
    raw: Result<String, env::VarError>,
) -> Result<Option<BTreeSet<PathBuf>>, ServiceError> {
    match raw {
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => {
            Err(ServiceError::Config("non-UTF-8 PM_VERIFY_RUNNER_ALLOWLIST"))
        }
        Ok(val) => parse_runner_allowlist(&val).map(Some),
    }
}

fn parse_runner_allowlist(raw: &str) -> Result<BTreeSet<PathBuf>, ServiceError> {
    if raw.trim().is_empty() {
        return Err(ServiceError::Config("empty PM_VERIFY_RUNNER_ALLOWLIST"));
    }
    let mut set = BTreeSet::new();
    for entry in raw.split(':') {
        if entry.is_empty() {
            return Err(ServiceError::Config(
                "empty entry in PM_VERIFY_RUNNER_ALLOWLIST",
            ));
        }
        let path = Path::new(entry);
        if !is_safe_abs_path(path) {
            return Err(ServiceError::Config(
                "relative or traversal path in allowlist",
            ));
        }
        let canonical = fs::canonicalize(path)
            .map_err(|_| ServiceError::Config("allowlisted runner path cannot be resolved"))?;
        set.insert(canonical);
    }
    Ok(set)
}

fn parse_runner_max_mem_bytes(raw: Option<String>) -> Result<u64, ServiceError> {
    let bytes = match raw {
        Some(val) => val
            .parse::<u64>()
            .map_err(|_| ServiceError::Config("invalid PM_VERIFY_RUNNER_MAX_MEM_BYTES"))?,
        None => DEFAULT_RUNNER_MAX_MEM_BYTES,
    };
    if !(MIN_RUNNER_MAX_MEM_BYTES..=MAX_RUNNER_MAX_MEM_BYTES).contains(&bytes) {
        return Err(ServiceError::Config(
            "PM_VERIFY_RUNNER_MAX_MEM_BYTES out of allowed range",
        ));
    }
    Ok(bytes)
}

fn touch_heartbeat(path: &Path) {
    let Ok(mut file) = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        eprintln!("verifier service warning: failed to open heartbeat file");
        return;
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        eprintln!("verifier service warning: heartbeat path is not a regular file");
        return;
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if writeln!(file, "{secs}").is_err() {
        eprintln!("verifier service warning: failed to write heartbeat file");
    }
}

#[derive(Deserialize)]
struct Claim {
    lease: ExecutionLease,
    request: Request,
}

pub(super) fn capability_matches(configured: &str, claimed: &str) -> bool {
    configured == claimed || (configured == "lean4:l1" && claimed == "lean4:l1-draft")
}

#[derive(Deserialize)]
struct CapacityReply {
    protocol: u8,
    resource_decline: bool,
    #[serde(default)]
    dispatch_ack: bool,
    #[serde(default)]
    tres_supported: bool,
    ttl_secs: u64,
}

fn capacity_url(cfg: &ServiceConfig) -> Result<reqwest::Url, ServiceError> {
    cfg.base
        .join("v1/capacity")
        .map_err(|_| ServiceError::Config("invalid capacity endpoint"))
}

fn current_capacity(cfg: &ServiceConfig) -> Result<MemorySample, &'static str> {
    let mut pressure = cfg.pressure.lock().unwrap_or_else(|e| e.into_inner());
    let (budget, sample) = pm_executor::resources::sample_budget_with_limit(
        &cfg.proc_path,
        &cfg.cgroups_path,
        cfg.local_lean.as_ref().map_or(1, |lean| lean.threads),
        cfg.max_concurrency,
    );
    cfg.ledger.update_budget(budget);
    pressure.update(Instant::now(), || {
        if budget.cpu_millis == 0 || budget.memory_bytes == 0 {
            MemorySample::default()
        } else {
            sample
        }
    });
    if budget.cpu_millis == 0
        || budget.memory_bytes == 0
        || sample.available_bytes.is_none()
        || sample.cgroup_read_error
    {
        return Err("resource sample unavailable");
    }
    if pressure.paused() {
        return Err("memory pressure or recovery pending");
    }
    Ok(sample)
}

// The shared resolver rounds fractional quotas up. Only a sub-core worker
// needs that exception: whole threads on all slots must fit simultaneously.
fn slot_lean_threads(
    explicit: Option<u16>,
    budget: ResourceBudget,
) -> Result<u16, pm_executor::settings::ThreadConfigError> {
    let share = budget.cpu_millis / u64::from(budget.slots.max(1));
    let quota = if share < 1000 {
        share
    } else {
        share / 1000 * 1000
    };
    pm_executor::settings::resolve_lean_threads(explicit, u16::MAX, quota)
}

fn plan_need(plan: &mut Plan, cfg: &ServiceConfig) -> Result<ResourceNeed, &'static str> {
    let budget = cfg.ledger.budget();
    let cpu = budget.cpu_millis;
    match plan {
        Plan::Lean(lean) => {
            if let Some(operator) = &cfg.local_lean {
                if operator.memory_explicit && lean.memory_mb > operator.memory_mb {
                    return Err("plan exceeds PM_VERIFY_LEAN_MEMORY_MB");
                }
                if operator.threads_explicit {
                    if lean.threads_explicit && lean.threads > operator.threads {
                        return Err("plan exceeds PM_VERIFY_LEAN_THREADS");
                    }
                    if !lean.threads_explicit {
                        lean.threads = operator.threads;
                        lean.threads_explicit = true;
                    }
                }
            }
            lean.threads = slot_lean_threads(lean.threads_explicit.then_some(lean.threads), budget)
                .map_err(|_| "Lean threads exceed effective CPU quota")?;
            if lean.mathlib_required && lean.memory_mb < plan::MATHLIB_LEAN_MEMORY_MB {
                return Err("Mathlib exceeds explicit Lean memory ceiling");
            }
            Ok(pm_executor::resources::lean_need(
                lean.threads,
                lean.memory_mb,
                cpu,
            ))
        }
        Plan::Runner(runner) => {
            runner.snapshot_job();
            let Some((_, job)) = runner.snapshot.as_deref() else {
                // Preserve the environment-fault receipt for invalid inputs.
                return Ok(ResourceNeed {
                    cpu_millis: 1000.min(cpu),
                    memory_bytes: cfg.runner_max_mem_bytes.min(RUNNER_MIN_RESERVATION_BYTES),
                });
            };
            let job_mem_bytes = job.max_memory_mb.saturating_mul(1 << 20);
            if job_mem_bytes > cfg.runner_max_mem_bytes {
                return Err("runner job max_memory_mb exceeds PM_VERIFY_RUNNER_MAX_MEM_BYTES");
            }
            let req_cpu = job.cpu_millis();
            if req_cpu == 0 || req_cpu > cpu {
                return Err("runner job max_cpus exceeds static CPU budget");
            }
            runner.timeout_secs = runner.timeout_secs.min(job.timeout_secs);
            runner.max_output_bytes = runner
                .max_output_bytes
                .min(job.max_output_bytes.min(usize::MAX as u64) as usize);
            if runner.timeout_secs == 0 || runner.max_output_bytes < 1024 {
                return Err("runner job timeout or max_output_bytes out of bounds");
            }
            Ok(ResourceNeed {
                cpu_millis: req_cpu,
                memory_bytes: job_mem_bytes
                    .saturating_add(RUNNER_VM_HEADROOM_BYTES)
                    .min(cfg.runner_max_mem_bytes),
            })
        }
    }
}

fn scoped_request(
    claim: reqwest::blocking::RequestBuilder,
    cfg: &ServiceConfig,
) -> reqwest::blocking::RequestBuilder {
    CapacityScopeHeaders::from_cfg(cfg).apply(claim)
}

fn capacity_payload(cfg: &ServiceConfig, available_slots: u8, reason: &str) -> serde_json::Value {
    // Lean and Runner share the same host/cgroup pressure and reservation
    // ledger. Match current_capacity's lock order so a concurrent poll cannot
    // mix the available memory from one refresh with another's ceiling.
    let (budget, free) = {
        let pressure = cfg.pressure.lock().unwrap_or_else(|e| e.into_inner());
        cfg.ledger
            .dispatch_capacity_with_memory(pressure.available_bytes())
    };
    // Reassess exclusions from before aggregate Runner memory contention
    // was classified as temporary. Keep unrelated Lean fingerprints stable.
    let policy = if cfg.local_runner.is_some() {
        ":runner-admission-v2"
    } else {
        ""
    };
    // Sampled slots fluctuate with MemAvailable, including during a probe.
    // Keep readiness tied to operator settings and stable resource ceilings.
    let mut hash = Sha256::new();
    hash.update(format!(
        "{}:{}:{}:{}{policy}",
        cfg.config_id, budget.cpu_millis, budget.memory_bytes, cfg.max_concurrency
    ));
    if let Some(lean) = &cfg.local_lean {
        // A fast restart must prove the new executable and workspace. Use
        // length-prefixed OS bytes so separators in paths cannot alias.
        hash.update(b"\0lean-execution-v1\0");
        for field in [
            lean.lean.as_os_str().as_encoded_bytes(),
            lean.lake
                .as_deref()
                .map_or(&[][..], |p| p.as_os_str().as_encoded_bytes()),
            lean.directory.as_os_str().as_encoded_bytes(),
            lean.revision.as_bytes(),
        ] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field);
        }
    }
    let config_id = hex::encode(hash.finalize());
    let max_slots = budget.slots.min(64) as u8;
    let mathlib = cfg.mathlib
        && pm_executor::resources::lean_need(
            1,
            cfg.local_lean
                .as_ref()
                .map_or(plan::MATHLIB_LEAN_MEMORY_MB, |v| {
                    v.memory_mb.max(plan::MATHLIB_LEAN_MEMORY_MB)
                }),
            budget.cpu_millis,
        )
        .memory_bytes
        .saturating_add(pm_executor::capacity::DEFAULT_SAFETY_MARGIN_BYTES)
            <= budget.memory_bytes;
    let mut report = json!({
        "protocol": 1,
        "available_slots": available_slots.min(max_slots),
        "max_slots": max_slots,
        "max_concurrency": max_slots,
        "reason": reason,
        "config_id": config_id,
        "mathlib": mathlib,
    });
    let tres = WorkerTres {
        cpu_millis_total: budget.cpu_millis,
        cpu_millis_available: free.cpu_millis,
        mem_mib_total: budget.memory_bytes >> 20,
        mem_mib_available: free.memory_bytes >> 20,
    };
    // A failed resource sample still needs to be able to announce a pause.
    if available_slots > 0 && tres.is_valid() {
        report["tres"] = json!(tres);
    }
    report
}

fn active_announced_slots(cfg: &ServiceConfig) -> u8 {
    cfg.ledger.used().2.min(cfg.ledger.budget().slots).min(64) as u8
}

enum InterruptibleOp<T> {
    Completed(T),
    ForceStopped,
    Disconnected,
}

fn wait_step_for_phase(phase: ShutdownPhase) -> Option<Duration> {
    match phase {
        ShutdownPhase::ForceStop => None,
        ShutdownPhase::Draining { deadline } => Some(
            deadline
                .saturating_duration_since(Instant::now())
                .min(SHUTDOWN_POLL_STEP),
        ),
        ShutdownPhase::Running => Some(SHUTDOWN_POLL_STEP),
    }
}

fn run_until_force_stop<T: Send + 'static>(
    shutdown: &ShutdownControl,
    op: impl FnOnce() -> T + Send + 'static,
) -> InterruptibleOp<T> {
    run_interruptible(shutdown, None, op)
}

fn run_interruptible<T: Send + 'static>(
    shutdown: &ShutdownControl,
    cutoff: Option<Instant>,
    op: impl FnOnce() -> T + Send + 'static,
) -> InterruptibleOp<T> {
    if shutdown.phase() == ShutdownPhase::ForceStop {
        return InterruptibleOp::ForceStopped;
    }
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(op());
    });
    loop {
        // Reap an already-ready result before checking ForceStop so a completed
        // operation is not misreported as having an unknown outcome.
        match rx.try_recv() {
            Ok(result) => return InterruptibleOp::Completed(result),
            Err(mpsc::TryRecvError::Disconnected) => return InterruptibleOp::Disconnected,
            Err(mpsc::TryRecvError::Empty) => {}
        }
        let Some(step) = wait_step_for_phase(shutdown.phase()) else {
            return InterruptibleOp::ForceStopped;
        };
        let step = cutoff.map_or(step, |end| {
            step.min(end.saturating_duration_since(Instant::now()))
        });
        if step.is_zero() {
            return InterruptibleOp::ForceStopped;
        }
        match rx.recv_timeout(step) {
            Ok(result) => return InterruptibleOp::Completed(result),
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => return InterruptibleOp::Disconnected,
        }
    }
}

fn announce_draining_best_effort(
    short_client: &Client,
    cfg: &ServiceConfig,
    shutdown: &ShutdownControl,
) {
    if !matches!(shutdown.phase(), ShutdownPhase::Draining { .. }) {
        return;
    }
    if shutdown.is_draining_delivered() || !shutdown.mark_draining_sync_attempted() {
        cfg.capacity_tracker.clear_positive();
        return;
    }
    let Ok(url) = capacity_url(cfg) else {
        cfg.capacity_tracker.clear_positive();
        return;
    };
    let announcement = cfg.capacity_tracker.begin_announcement(0, None);
    let req = scoped_request(short_client.post(url), cfg)
        .header(CAPACITY_SEQ_HEADER, &announcement.header_value)
        .bearer_auth(&cfg.token)
        .json(&capacity_payload(cfg, 0, "draining"));
    if matches!(
        run_until_force_stop(shutdown, move || {
            let resp = req.send().map_err(|_| ServiceError::Transport)?;
            parse_capacity_response(resp)
        }),
        InterruptibleOp::Completed(Ok(_))
    ) {
        shutdown.mark_draining_delivered();
    }
}

fn spawn_draining_announcement(
    short_client: &Client,
    cfg: &ServiceConfig,
    shutdown: &ShutdownControl,
) {
    if shutdown.is_draining_delivered() {
        cfg.capacity_tracker.clear_positive();
        return;
    }
    let Ok(url) = capacity_url(cfg) else {
        cfg.capacity_tracker.clear_positive();
        return;
    };
    let announcement = cfg.capacity_tracker.begin_announcement(0, None);
    let req = scoped_request(short_client.post(url), cfg)
        .header(CAPACITY_SEQ_HEADER, &announcement.header_value)
        .bearer_auth(&cfg.token)
        .json(&capacity_payload(cfg, 0, "draining"));
    let delivered = Arc::clone(&shutdown.draining_delivered);
    thread::spawn(move || {
        if let Ok(resp) = req.send() {
            if parse_capacity_response(resp).is_ok() {
                delivered.store(true, Ordering::Release);
            }
        }
    });
}

fn is_loopback_url(url: &reqwest::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.trim_end_matches('.').eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn build_http_client(base: &reqwest::Url, timeout: Duration) -> Result<Client, ServiceError> {
    let mut builder = Client::builder()
        .retry(reqwest::retry::never())
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    if is_loopback_url(base) {
        builder = builder.no_proxy();
    }
    builder.build().map_err(|_| ServiceError::Transport)
}

fn build_renew_client(base: &reqwest::Url) -> Result<Client, ServiceError> {
    build_http_client(base, Duration::from_secs(RENEW_HTTP_TIMEOUT_SECS))
}

fn compute_renew_interval(lease: &ExecutionLease, override_interval: Option<Duration>) -> Duration {
    let ttl = lease.expires_at.saturating_sub(lease.acquired_at);
    override_interval
        .unwrap_or_else(|| Duration::from_secs((ttl / 3).clamp(1, 40)))
        .min(Duration::from_secs(ttl) / 2)
}

fn server_time(response: &reqwest::blocking::Response) -> Result<Option<Duration>, ServiceError> {
    response
        .headers()
        .get(pm_verifier_contract::protocol::SERVER_TIME_MS_HEADER)
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|s| s.parse().ok())
                .map(Duration::from_millis)
                .ok_or(ServiceError::LeaseLost)
        })
        .transpose()
}

// Measure coverage in the server's clock domain and charge the entire HTTP
// round trip. Leave one poll step to observe expiry and kill the process group.
fn lease_deadline(sent: Instant, server_now: Option<Duration>, expiry: u64, ttl: u64) -> Instant {
    let ttl = Duration::from_secs(ttl);
    let remaining = match server_now {
        Some(now) => Duration::from_secs(expiry).saturating_sub(now).min(ttl),
        // Older servers grant the same TTL on every renewal. Their clock is
        // floored to seconds, so the last fractional second isn't guaranteed.
        None => ttl.saturating_sub(Duration::from_secs(1)),
    };
    sent.checked_add(remaining.saturating_sub(SHUTDOWN_POLL_STEP))
        .unwrap_or(sent)
}

#[derive(Clone)]
struct RenewControl {
    deadline: Arc<Mutex<Instant>>,
    done: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
    completing: Arc<AtomicBool>,
    state: Arc<AtomicU8>,
    shutdown: ShutdownControl,
}

impl RenewControl {
    fn new(shutdown: ShutdownControl, deadline: Instant) -> Self {
        Self {
            deadline: Arc::new(Mutex::new(deadline)),
            done: Arc::new(AtomicBool::new(false)),
            cancel: Arc::new(AtomicBool::new(false)),
            completing: Arc::new(AtomicBool::new(false)),
            state: Arc::new(AtomicU8::new(RENEW_ACTIVE)),
            shutdown,
        }
    }

    fn deadline(&self) -> Instant {
        *self.deadline.lock().unwrap()
    }

    fn expired(&self) -> bool {
        let deadline = self.deadline.lock().unwrap();
        Instant::now() >= *deadline
    }

    // Lean, Lake and workspace locks poll only the executor cancellation flag.
    // Follow the same confirmed deadline as Runner even if renewal is blocked
    // in HTTP or logging. Dropping the sender wakes the watchdog on scope exit.
    fn with_lease_watchdog<T>(&self, run: impl FnOnce(&AtomicBool) -> T) -> std::io::Result<T> {
        thread::scope(|scope| {
            let (_done, finished) = mpsc::channel::<()>();
            #[cfg(test)]
            if let Some(errno) = self.shutdown.watchdog_spawn_error {
                return Err(std::io::Error::from_raw_os_error(errno));
            }
            thread::Builder::new()
                .name("pm-lease-watchdog".into())
                .spawn_scoped(scope, move || loop {
                    let remaining = {
                        let deadline = self.deadline.lock().unwrap();
                        deadline.saturating_duration_since(Instant::now())
                    };
                    if remaining.is_zero() {
                        self.cancel.store(true, Ordering::Release);
                        return;
                    }
                    if !matches!(
                        finished.recv_timeout(remaining.min(SHUTDOWN_POLL_STEP)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        return;
                    }
                })?;
            Ok(run(&self.cancel))
        })
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire) || self.expired()
    }
}

struct LeaseRenewer {
    handle: thread::JoinHandle<()>,
    exited: mpsc::Receiver<()>,
}

struct ExitSignal(mpsc::Sender<()>);

impl Drop for ExitSignal {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

fn spawn_lease_renewer(
    client: Client,
    renew_url: reqwest::Url,
    token: String,
    lease: &ExecutionLease,
    interval: Duration,
    heartbeat_file: PathBuf,
    control: &RenewControl,
) -> Result<LeaseRenewer, ServiceError> {
    let lease = lease.clone();
    let ttl = lease.expires_at - lease.acquired_at;
    let shutdown = control.shutdown.clone();
    let renew = move |retry: &Retry, cutoff: Instant| -> Result<Instant, ServiceError> {
        let req = client
            .post(renew_url.clone())
            .bearer_auth(&token)
            .json(&json!({ "request_id": lease.request_id, "lease_id": lease.lease_id }));
        let timeout = cutoff.min(Instant::now() + Duration::from_secs(RENEW_HTTP_TIMEOUT_SECS));
        let req = retry.request_until(req, Some(timeout))?;
        let expected = lease.clone();
        #[cfg(test)]
        let body_started = shutdown.renew_body_started.clone();
        let sent = Instant::now();
        match run_interruptible(&shutdown, Some(cutoff), move || {
            let resp = req.send().map_err(transport_error)?;
            let code = resp.status().as_u16();
            if resp.status().is_success() {
                #[cfg(test)]
                let resp = {
                    let mut resp = resp;
                    if let Some(started) = body_started {
                        // The stalled-response fixture sends a leading JSON space.
                        let mut prefix = [0];
                        resp.read_exact(&mut prefix).unwrap();
                        assert_eq!(prefix, [b' ']);
                        started.send(()).unwrap();
                    }
                    resp
                };
                let server_now = server_time(&resp)?;
                let renewed = resp
                    .json::<ExecutionLease>()
                    .map_err(|err| retry::decode_error(err, ServiceError::LeaseLost))?;
                let valid = renewed.validate().is_ok()
                    && renewed.lease_id == expected.lease_id
                    && renewed.request_id == expected.request_id
                    && renewed.worker_id == expected.worker_id
                    && renewed.acquired_at == expected.acquired_at
                    && renewed.epoch == expected.epoch
                    && renewed.attempt == expected.attempt;
                valid
                    .then(|| lease_deadline(sent, server_now, renewed.expires_at, ttl))
                    .ok_or(ServiceError::LeaseLost)
            } else if matches!(code, 401 | 403) {
                Err(ServiceError::Unauthorized)
            } else if matches!(code, 404 | 409) {
                Err(ServiceError::LeaseLost)
            } else {
                Err(retry::status_error(&resp))
            }
        }) {
            InterruptibleOp::Completed(result) => result,
            InterruptibleOp::Disconnected => Err(ServiceError::Transport),
            InterruptibleOp::ForceStopped => Err(ServiceError::LeaseLost),
        }
    };

    let mut deadline = control.deadline();
    if deadline <= Instant::now() {
        // A long poll may have waited longer than a TTL before assignment.
        // Require a fresh confirmation before doing any work in that case.
        let fresh = renew(
            &Retry::default(),
            Instant::now() + Duration::from_secs(RENEW_HTTP_TIMEOUT_SECS),
        )?;
        if fresh <= Instant::now() {
            return Err(ServiceError::LeaseLost);
        }
        *control.deadline.lock().unwrap() = fresh;
        deadline = fresh;
    }
    let control = control.clone();
    let renew_at = move |now: Instant, end: Instant| {
        now + interval.min(end.saturating_duration_since(now) / 2)
    };
    let (exit_tx, exit_rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let _exit_signal = ExitSignal(exit_tx);
        let mut retry = Retry::default();
        let mut next_renew = renew_at(Instant::now(), deadline);
        while !control.done.load(Ordering::Acquire) {
            // Keep renewing during bounded drain while the lease is covered.
            let now = Instant::now();
            if now >= deadline {
                control.state.store(RENEW_LOST, Ordering::Release);
                control.cancel.store(true, Ordering::Release);
                break;
            }
            if control.shutdown.phase() == ShutdownPhase::ForceStop {
                control.cancel.store(true, Ordering::Release);
                break;
            }
            if now >= next_renew {
                let outcome = renew(&retry, deadline);
                if control.shutdown.phase() == ShutdownPhase::ForceStop {
                    control.cancel.store(true, Ordering::Release);
                    break;
                }
                // A late success cannot bridge a gap in coverage, even if
                // blocking HTTP body reads outlive their request timeout.
                if Instant::now() >= deadline {
                    continue;
                }
                match outcome {
                    Ok(fresh) => {
                        // Serialize confirmation with local expiry checks.
                        // Never hold this lock while doing HTTP, logging or file I/O.
                        {
                            let mut confirmed = control.deadline.lock().unwrap();
                            let now = Instant::now();
                            if now >= *confirmed || now >= fresh {
                                control.state.store(RENEW_LOST, Ordering::Release);
                                control.cancel.store(true, Ordering::Release);
                                break;
                            }
                            *confirmed = fresh;
                        }
                        deadline = fresh;
                        next_renew = renew_at(Instant::now(), deadline);
                        retry = Retry::default();
                        touch_heartbeat(&heartbeat_file);
                    }
                    Err(ServiceError::Unauthorized) => {
                        control.state.store(RENEW_UNAUTHORIZED, Ordering::Release);
                        control.cancel.store(true, Ordering::Release);
                        break;
                    }
                    Err(ServiceError::LeaseLost) => {
                        if control.completing.load(Ordering::Acquire) {
                            // A concurrent POST /v1/complete may have already consumed the lease.
                            control
                                .state
                                .store(RENEW_CONFLICT_DURING_COMPLETE, Ordering::Release);
                        } else {
                            control.state.store(RENEW_LOST, Ordering::Release);
                            control.cancel.store(true, Ordering::Release);
                        }
                        break;
                    }
                    Err(err) => {
                        eprintln!("verifier service warning: renewal failed ({err})");
                        let retry_delay = if err.is_transient() {
                            retry.delay(&err, Duration::from_secs(RENEW_RETRY_CAP_SECS))
                        } else {
                            retry = Retry::default();
                            interval.max(Duration::from_secs(1))
                        };
                        // Respect Retry-After, even when it outlasts coverage.
                        let now = Instant::now();
                        next_renew = now + retry_delay.min(deadline.saturating_duration_since(now));
                    }
                }
            }
            thread::sleep(
                SHUTDOWN_POLL_STEP.min(next_renew.saturating_duration_since(Instant::now())),
            );
        }
    });
    Ok(LeaseRenewer {
        handle,
        exited: exit_rx,
    })
}

fn handle_pre_start_drain(
    short_client: &Client,
    cfg: &ServiceConfig,
    shutdown: &ShutdownControl,
    lease: &ExecutionLease,
    negotiated_decline: bool,
) -> Option<TickOutcome> {
    let phase = shutdown.phase();
    if phase == ShutdownPhase::Running {
        return None;
    }
    if !negotiated_decline {
        return match phase {
            ShutdownPhase::Draining { .. } => None,
            ShutdownPhase::ForceStop => Some(TickOutcome::Stopped),
            ShutdownPhase::Running => None,
        };
    }
    if phase == ShutdownPhase::ForceStop {
        eprintln!(
            "verifier service: force stop before start (request_id={}, lease_id={}); skipping decline and letting lease protocol reclaim",
            lease.request_id, lease.lease_id
        );
        return Some(TickOutcome::Stopped);
    }
    match post_lease_action(
        short_client,
        cfg,
        "v1/decline",
        lease,
        json!({ "reason": "temporary" }),
        shutdown,
        None,
    ) {
        Ok(()) => {
            eprintln!(
                "verifier service: returned pre-start lease via temporary decline during drain"
            );
        }
        Err(ServiceError::LeaseLost) => {
            eprintln!("verifier service: pre-start lease already expired/lost during drain");
        }
        Err(err) => {
            eprintln!(
                "verifier service warning: temporary decline outcome unknown during drain (request_id={}, lease_id={}): {err}; letting lease protocol reclaim",
                lease.request_id, lease.lease_id
            );
        }
    }
    if matches!(shutdown.phase(), ShutdownPhase::Draining { .. }) {
        announce_draining_best_effort(short_client, cfg, shutdown);
    }
    Some(TickOutcome::Stopped)
}

fn stop_lease_renewer(control: &RenewControl, renewer: &mut Option<LeaseRenewer>) {
    control.done.store(true, Ordering::Release);
    let Some(LeaseRenewer { handle, exited }) = renewer.take() else {
        return;
    };
    loop {
        match exited.try_recv() {
            Ok(()) | Err(mpsc::TryRecvError::Disconnected) => {
                let _ = handle.join();
                return;
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
        if control.expired() {
            // A blocked log sink must not keep the slot occupied after expiry.
            return;
        }
        let Some(step) = wait_step_for_phase(control.shutdown.phase()) else {
            // ForceStop: give an idle renewer (50ms poll) a short grace window to exit
            // cleanly; if it is stuck in an in-flight 10s HTTP request, detach it so
            // shutdown stays strictly bounded.
            match exited.recv_timeout(FORCE_STOP_JOIN_GRACE) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let _ = handle.join();
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    eprintln!(
                        "verifier service warning: lease renewer HTTP request still in flight at force stop; detaching for bounded shutdown"
                    );
                }
            }
            return;
        };
        match exited.recv_timeout(step) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = handle.join();
                return;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
        }
    }
}

// Dropping a JoinHandle detaches its thread. Signal both loops even if
// dispatch unwinds before the normal bounded joins in stop_job_background.
struct StopJobOnDrop<'a>(&'a AtomicBool);

impl Drop for StopJobOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

fn stop_job_background(
    control: &RenewControl,
    renewer: &mut Option<LeaseRenewer>,
    keepalive: &mut Option<CapacityKeepaliveHandle>,
) {
    control.done.store(true, Ordering::Release);
    stop_lease_renewer(control, renewer);
    stop_capacity_keepalive(control, keepalive);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TickOutcome {
    Idle,
    Processed,
    Stopped,
    Paused,
}

enum RemotePayloadFetch {
    Found(Box<Plan>),
    MissingOrInvalid,
    Error(ServiceError),
}

fn fetch_remote_lean_payload(
    client: &Client,
    cfg: &ServiceConfig,
    local_lean: &LocalLeanConfig,
    lease: &ExecutionLease,
    request: &Request,
    shutdown: &ShutdownControl,
) -> RemotePayloadFetch {
    let Ok(url) = cfg.base.join("v1/payload") else {
        return RemotePayloadFetch::Error(ServiceError::Config("invalid payload endpoint"));
    };
    let req = client.post(url).bearer_auth(&cfg.token).json(&json!({
        "request_id": lease.request_id,
        "lease_id": lease.lease_id,
    }));
    enum RemotePayloadRaw {
        Found(Box<RemoteLeanPayload>),
        MissingOrInvalid,
        Error(ServiceError),
    }
    let payload = match run_until_force_stop(shutdown, move || {
        let Ok(resp) = req.send() else {
            return RemotePayloadRaw::Error(ServiceError::Transport);
        };
        match resp.status().as_u16() {
            200 => {}
            401 | 403 => return RemotePayloadRaw::Error(ServiceError::Unauthorized),
            409 => return RemotePayloadRaw::Error(ServiceError::LeaseLost),
            404 => return RemotePayloadRaw::MissingOrInvalid,
            _ => return RemotePayloadRaw::Error(retry::status_error(&resp)),
        }
        let mut raw = Vec::new();
        if resp
            .take(MAX_REMOTE_PAYLOAD_BYTES + 1)
            .read_to_end(&mut raw)
            .is_err()
        {
            return RemotePayloadRaw::Error(ServiceError::Transport);
        }
        if raw.len() as u64 > MAX_REMOTE_PAYLOAD_BYTES {
            return RemotePayloadRaw::MissingOrInvalid;
        }
        match serde_json::from_slice::<RemoteLeanPayload>(&raw) {
            Ok(payload) => RemotePayloadRaw::Found(Box::new(payload)),
            Err(_) => RemotePayloadRaw::MissingOrInvalid,
        }
    }) {
        InterruptibleOp::Completed(RemotePayloadRaw::Found(payload)) => payload,
        InterruptibleOp::Completed(RemotePayloadRaw::MissingOrInvalid) => {
            return RemotePayloadFetch::MissingOrInvalid;
        }
        InterruptibleOp::Completed(RemotePayloadRaw::Error(err)) => {
            return RemotePayloadFetch::Error(err);
        }
        InterruptibleOp::ForceStopped | InterruptibleOp::Disconnected => {
            return RemotePayloadFetch::Error(ServiceError::Transport);
        }
    };
    if payload.request != *request {
        return RemotePayloadFetch::MissingOrInvalid;
    }
    RemotePayloadFetch::Found(Box::new(Plan::Lean(local_lean.build_plan(*payload))))
}

enum ClaimResponse {
    Claimed(Box<Claim>, Option<Duration>),
    Empty,
    CapacityPaused,
}

fn fetch_remote_runner_payload(
    client: &Client,
    cfg: &ServiceConfig,
    local_runner: &LocalRunnerConfig,
    lease: &ExecutionLease,
    request: &Request,
    shutdown: &ShutdownControl,
) -> RemotePayloadFetch {
    let Ok(url) = cfg.base.join("v1/runner-payload") else {
        return RemotePayloadFetch::Error(ServiceError::Config("invalid runner-payload endpoint"));
    };
    let req = client.post(url).bearer_auth(&cfg.token).json(&json!({
        "request_id": lease.request_id,
        "lease_id": lease.lease_id,
    }));
    enum RemoteRunnerRaw {
        Found(Box<RemoteRunnerPayload>),
        MissingOrInvalid,
        Error(ServiceError),
    }
    let payload = match run_until_force_stop(shutdown, move || {
        let Ok(resp) = req.send() else {
            return RemoteRunnerRaw::Error(ServiceError::Transport);
        };
        match resp.status().as_u16() {
            200 => {}
            401 | 403 => return RemoteRunnerRaw::Error(ServiceError::Unauthorized),
            409 => return RemoteRunnerRaw::Error(ServiceError::LeaseLost),
            404 => return RemoteRunnerRaw::MissingOrInvalid,
            _ => return RemoteRunnerRaw::Error(retry::status_error(&resp)),
        }
        let mut raw = Vec::new();
        if resp
            .take(MAX_REMOTE_RUNNER_PAYLOAD_BYTES + 1)
            .read_to_end(&mut raw)
            .is_err()
        {
            return RemoteRunnerRaw::Error(ServiceError::Transport);
        }
        if raw.len() as u64 > MAX_REMOTE_RUNNER_PAYLOAD_BYTES {
            return RemoteRunnerRaw::MissingOrInvalid;
        }
        match serde_json::from_slice::<RemoteRunnerPayload>(&raw) {
            Ok(payload) => RemoteRunnerRaw::Found(Box::new(payload)),
            Err(_) => RemoteRunnerRaw::MissingOrInvalid,
        }
    }) {
        InterruptibleOp::Completed(RemoteRunnerRaw::Found(payload)) => payload,
        InterruptibleOp::Completed(RemoteRunnerRaw::MissingOrInvalid) => {
            return RemotePayloadFetch::MissingOrInvalid;
        }
        InterruptibleOp::Completed(RemoteRunnerRaw::Error(err)) => {
            return RemotePayloadFetch::Error(err);
        }
        InterruptibleOp::ForceStopped | InterruptibleOp::Disconnected => {
            return RemotePayloadFetch::Error(ServiceError::Transport);
        }
    };
    if payload.request != *request
        || hex::encode(Sha256::digest(payload.job_json.as_bytes())) != request.content_sha256
    {
        return RemotePayloadFetch::MissingOrInvalid;
    }
    RemotePayloadFetch::Found(Box::new(Plan::Runner(local_runner.build_plan(*payload))))
}

fn execute_claim_request(
    claim_req: reqwest::blocking::RequestBuilder,
) -> Result<ClaimResponse, ServiceError> {
    let claim_resp = claim_req.send().map_err(transport_error)?;
    match claim_resp.status().as_u16() {
        409 => return Ok(ClaimResponse::CapacityPaused),
        422 => {
            return Err(ServiceError::Config(
                "server scope or mandatory Mathlib challenge incompatible with Worker budget",
            ));
        }
        _ => {}
    }
    let claim_resp = check_status(claim_resp)?;
    let server_now = server_time(&claim_resp)?;
    match claim_resp
        .json::<Option<Claim>>()
        .map_err(|err| retry::decode_error(err, ServiceError::Decode("claim")))?
    {
        Some(claim) => Ok(ClaimResponse::Claimed(Box::new(claim), server_now)),
        None => Ok(ClaimResponse::Empty),
    }
}

fn tick(
    client: &Client,
    renew_client: &Client,
    cfg: &ServiceConfig,
    shutdown: &ShutdownControl,
    long_poll: bool,
) -> Result<TickOutcome, ServiceError> {
    tick_with_retry(
        client,
        renew_client,
        cfg,
        shutdown,
        long_poll,
        &mut Retry::default(),
    )
}

fn tick_with_retry(
    client: &Client,
    renew_client: &Client,
    cfg: &ServiceConfig,
    shutdown: &ShutdownControl,
    long_poll: bool,
    retry: &mut Retry,
) -> Result<TickOutcome, ServiceError> {
    // Re-sample after compilation, but probe at most once per tick.
    let mut measured = false;
    let (mut reservation, budget, minimum) = loop {
        if shutdown.phase() != ShutdownPhase::Running {
            return Ok(TickOutcome::Stopped);
        }
        let sample = match current_capacity(cfg) {
            Ok(sample) => sample,
            Err(reason) => {
                eprintln!("verifier service paused: {reason}");
                if announce_capacity(client, cfg, 0, reason, shutdown, retry)?.is_none() {
                    return Ok(TickOutcome::Stopped);
                }
                return Ok(TickOutcome::Paused);
            }
        };
        let budget = cfg.ledger.budget();
        if let Some(lean) = &cfg.local_lean {
            if lean.threads_explicit && slot_lean_threads(Some(lean.threads), budget).is_err() {
                if announce_capacity(
                    client,
                    cfg,
                    0,
                    "configured threads exceed CPU budget",
                    shutdown,
                    retry,
                )?
                .is_none()
                {
                    return Ok(TickOutcome::Stopped);
                }
                return Ok(TickOutcome::Paused);
            }
        }
        let minimum = if let Some(lean) = cfg
            .local_lean
            .as_ref()
            .filter(|_| cfg.plans.is_none() || cfg.specialized.is_some())
        {
            pm_executor::resources::lean_need(lean.threads, lean.memory_mb, budget.cpu_millis)
        } else if cfg.local_lean.is_none()
            && (cfg.local_runner.is_some()
                || cfg
                    .capability
                    .as_deref()
                    .is_some_and(|cap| !cap.starts_with("lean4:")))
        {
            ResourceNeed {
                cpu_millis: 1000.min(budget.cpu_millis),
                memory_bytes: cfg.runner_max_mem_bytes.min(RUNNER_MIN_RESERVATION_BYTES),
            }
        } else {
            pm_executor::resources::lean_need(1, DEFAULT_LEAN_MEMORY_MB, budget.cpu_millis)
        };
        if minimum
            .memory_bytes
            .saturating_add(pm_executor::capacity::DEFAULT_SAFETY_MARGIN_BYTES)
            > budget.memory_bytes
        {
            if announce_capacity(
                client,
                cfg,
                0,
                "configured minimum exceeds static budget",
                shutdown,
                retry,
            )?
            .is_none()
            {
                return Ok(TickOutcome::Stopped);
            }
            return Ok(TickOutcome::Paused);
        }
        let mut reservation = match cfg.ledger.try_reserve(minimum, sample.available_bytes) {
            Ok(reservation) => reservation,
            Err(err) => {
                let used_slots = cfg.ledger.used().2;
                if err == AdmissionError::NoSlots && (used_slots > 0 || budget.slots > 0) {
                    return Ok(TickOutcome::Paused);
                }
                let available_slots = used_slots.min(budget.slots).min(64) as u8;
                if announce_capacity(
                    client,
                    cfg,
                    available_slots,
                    &format!("local resource reservation unavailable: {err:?}"),
                    shutdown,
                    retry,
                )?
                .is_none()
                    && shutdown.phase() != ShutdownPhase::Running
                {
                    return Ok(TickOutcome::Stopped);
                }
                return Ok(TickOutcome::Paused);
            }
        };
        let mut configured = cfg
            .pending_modules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if measured || configured.is_empty() {
            break (reservation, budget, minimum);
        }
        let local = cfg
            .local_lean
            .as_ref()
            .ok_or(ServiceError::Config("missing Lean baseline"))?;
        // Reserve the largest probe before launching any compiler. Explicit ceilings remain binding.
        let mut deferred = Vec::new();
        let is_mathlib = modules::needs_mathlib;
        if configured.iter().any(|n| is_mathlib(n)) && !local.memory_explicit {
            let need = pm_executor::resources::lean_need(
                local.threads,
                local.memory_mb.max(plan::MATHLIB_LEAN_MEMORY_MB),
                budget.cpu_millis,
            );
            let exceeds_static = need
                .memory_bytes
                .saturating_add(pm_executor::capacity::DEFAULT_SAFETY_MARGIN_BYTES)
                > budget.memory_bytes;
            if exceeds_static {
                (deferred, configured) = configured.into_iter().partition(|n| is_mathlib(n));
            } else if let Err(err) = reservation.adjust(need, sample.available_bytes) {
                match err {
                    AdmissionError::Cpu | AdmissionError::Memory => {
                        (deferred, configured) =
                            configured.into_iter().partition(|n| is_mathlib(n));
                    }
                    _ => {
                        drop(reservation);
                        if announce_capacity(
                            client,
                            cfg,
                            active_announced_slots(cfg),
                            &format!("local resource reservation unavailable: {err:?}"),
                            shutdown,
                            retry,
                        )?
                        .is_none()
                            && shutdown.phase() != ShutdownPhase::Running
                        {
                            return Ok(TickOutcome::Stopped);
                        }
                        return Ok(TickOutcome::Paused);
                    }
                }
            }
        }
        if configured.is_empty() {
            break (reservation, budget, minimum);
        }
        let result = modules::measure_until_shutdown(
            local,
            &configured,
            cfg.workspace_lock.as_deref(),
            &cfg.sandbox,
            shutdown,
            &cfg.heartbeat_file,
        );
        if shutdown.phase() != ShutdownPhase::Running {
            return Ok(TickOutcome::Stopped);
        }
        cfg.verified_modules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(result.verified);
        deferred.extend(result.retry);
        *cfg.pending_modules
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = deferred;
        touch_heartbeat(&cfg.heartbeat_file);
        measured = true;
    };
    reservation.set_waiting_for_claim(true);
    let Some(capacity_reply) = announce_capacity(
        client,
        cfg,
        cfg.ledger.budget().slots.min(64) as u8,
        "ready",
        shutdown,
        retry,
    )?
    else {
        // A competing slot can supersede the scalar handshake. Retry on
        // the next tick without claiming against unconfirmed capacity.
        return Ok(if shutdown.phase() == ShutdownPhase::Running {
            TickOutcome::Paused
        } else {
            TickOutcome::Stopped
        });
    };
    let negotiated_decline = capacity_reply.resource_decline;
    if shutdown.phase() != ShutdownPhase::Running {
        if matches!(shutdown.phase(), ShutdownPhase::Draining { .. }) {
            announce_draining_best_effort(renew_client, cfg, shutdown);
        }
        return Ok(TickOutcome::Stopped);
    }
    let claim_url = cfg
        .base
        .join("v1/resource-claim")
        .map_err(|_| ServiceError::Config("invalid claim endpoint"))?;
    let renew_url = cfg
        .base
        .join("v1/renew")
        .map_err(|_| ServiceError::Config("invalid renew endpoint"))?;
    let complete_url = cfg
        .base
        .join("v1/complete")
        .map_err(|_| ServiceError::Config("invalid complete endpoint"))?;

    let mut claim = scoped_request(client.post(claim_url), cfg);
    let modules_header = modules::header(
        &cfg.verified_modules
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
    );
    if !modules_header.is_empty() {
        claim = claim
            .header(
                "x-pm-capability",
                cfg.capability.as_deref().unwrap_or_default(),
            )
            .header(
                "x-pm-environment",
                cfg.environment.as_deref().unwrap_or_default(),
            )
            .header("x-pm-worker-id", &cfg.worker_id)
            .header("x-pm-lean-modules", modules_header);
    }
    if let Some(name) = cfg.display_name_header.lock().unwrap().as_ref() {
        claim = claim.header("x-pm-display-name-hex", name);
    }
    // Recovery polls must not occupy the remaining window with a 20s wait.
    let wait_enabled = long_poll && cfg.wait_secs > 0 && !retry.is_fast();
    if wait_enabled {
        claim = claim.header("x-pm-wait-secs", cfg.wait_secs.to_string());
    }
    let (claim_req, lookup) = dispatch_ack::prepare_claim(
        retry.request(claim.bearer_auth(&cfg.token))?,
        capacity_reply.dispatch_ack,
    )?;
    // A dispatch-ack lookup recovers the original grant. Keep the original
    // send time so recovery cannot add its own latency to the lease.
    let claim_sent = Instant::now();
    let claim_result = if wait_enabled {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(execute_claim_request(claim_req));
        });
        let mut draining_announced = false;
        let mut claim_wait_deadline: Option<Instant> = None;
        loop {
            match rx.try_recv() {
                Ok(result) => break result,
                Err(mpsc::TryRecvError::Disconnected) => break Err(ServiceError::Transport),
                Err(mpsc::TryRecvError::Empty) => {}
            }
            match shutdown.phase() {
                ShutdownPhase::ForceStop => {
                    eprintln!(
                        "verifier service: force stop while claim in flight; releasing local reservation and letting lease protocol reclaim if assigned"
                    );
                    return Ok(TickOutcome::Stopped);
                }
                ShutdownPhase::Draining { deadline } => {
                    if !draining_announced {
                        draining_announced = true;
                        spawn_draining_announcement(renew_client, cfg, shutdown);
                        claim_wait_deadline = Some(deadline.min(
                            Instant::now() + Duration::from_secs(cfg.wait_secs.saturating_add(5)),
                        ));
                    }
                    if claim_wait_deadline.is_some_and(|d| Instant::now() >= d) {
                        eprintln!(
                            "verifier service: claim long-poll exceeded bounded drain wait; releasing local reservation and letting lease protocol reclaim if assigned"
                        );
                        return Ok(TickOutcome::Stopped);
                    }
                }
                ShutdownPhase::Running => {}
            }
            let step = match claim_wait_deadline {
                Some(d) => d
                    .saturating_duration_since(Instant::now())
                    .min(SHUTDOWN_POLL_STEP),
                None => SHUTDOWN_POLL_STEP,
            };
            match rx.recv_timeout(step) {
                Ok(result) => break result,
                Err(mpsc::RecvTimeoutError::Disconnected) => break Err(ServiceError::Transport),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
            }
        }
    } else {
        match run_until_force_stop(shutdown, move || execute_claim_request(claim_req)) {
            InterruptibleOp::Completed(result) => result,
            InterruptibleOp::ForceStopped => {
                eprintln!(
                    "verifier service: force stop while claim in flight; releasing local reservation and letting lease protocol reclaim if assigned"
                );
                return Ok(TickOutcome::Stopped);
            }
            InterruptibleOp::Disconnected => Err(ServiceError::Transport),
        }
    };
    let claim_result =
        dispatch_ack::recover_claim(claim_result, lookup, client, cfg, shutdown, retry);
    let claim_response = match claim_result {
        Ok(claim) => claim,
        Err(ServiceError::Transport | ServiceError::Disconnected)
            if shutdown.phase() != ShutdownPhase::Running =>
        {
            eprintln!(
                "verifier service: claim HTTP outcome unknown during drain; letting lease protocol reclaim if assigned"
            );
            return Ok(TickOutcome::Stopped);
        }
        Err(err) => return Err(err),
    };
    // Keep the minimum reclaimable through payload fetch. adjust() commits
    // the full plan and clears this flag atomically, before /start.
    let (Claim { lease, request }, server_now) = match claim_response {
        ClaimResponse::Claimed(claim, server_now) => {
            // A shared PAT must not reassert its name after a successful poll.
            *cfg.display_name_header.lock().unwrap() = None;
            (*claim, server_now)
        }
        ClaimResponse::Empty => {
            *cfg.display_name_header.lock().unwrap() = None;
            return if shutdown.phase() != ShutdownPhase::Running {
                Ok(TickOutcome::Stopped)
            } else {
                Ok(TickOutcome::Idle)
            };
        }
        ClaimResponse::CapacityPaused => {
            return if shutdown.phase() != ShutdownPhase::Running {
                Ok(TickOutcome::Stopped)
            } else {
                Ok(TickOutcome::Paused)
            };
        }
    };

    lease.validate().map_err(|_| ServiceError::LeaseBinding)?;
    request.validate().map_err(|_| ServiceError::LeaseBinding)?;
    if lease.worker_id != cfg.worker_id
        || request.request_id != lease.request_id
        || !cfg
            .capability
            .as_deref()
            .is_none_or(|c| capability_matches(c, &request.capability))
        || !cfg
            .environment
            .as_deref()
            .is_none_or(|e| e == request.environment_id)
    {
        return Err(ServiceError::LeaseBinding);
    }

    if let Some(outcome) =
        handle_pre_start_drain(renew_client, cfg, shutdown, &lease, negotiated_decline)
    {
        return Ok(outcome);
    }

    let capacity_keepalive = CapacityKeepalive::from_cfg(cfg, capacity_reply.ttl_secs)?;
    let deadline = lease_deadline(
        claim_sent,
        server_now,
        lease.expires_at,
        lease.expires_at - lease.acquired_at,
    );
    if deadline <= Instant::now() && !wait_enabled {
        return Err(ServiceError::LeaseLost);
    }
    let control = RenewControl::new(shutdown.clone(), deadline);
    let _stop_job = StopJobOnDrop(&control.done);
    let mut renewer = Some(spawn_lease_renewer(
        renew_client.clone(),
        renew_url,
        cfg.token.clone(),
        &lease,
        compute_renew_interval(&lease, cfg.renew_interval),
        cfg.heartbeat_file.clone(),
        &control,
    )?);
    let mut keepalive = Some(spawn_capacity_keepalive(
        renew_client.clone(),
        cfg.token.clone(),
        capacity_keepalive,
        &control,
    ));

    // Specialized lanes always fetch data only. Even a stale same-host plan
    // may not replace the admitted toolkit, baseline or compiler.
    let local_plan = if cfg.specialized.is_some() {
        None
    } else {
        cfg.plans
            .as_deref()
            .and_then(|dir| load_plan(dir, &request.request_id))
    };
    let has_local_plan = local_plan.is_some();
    let mut fetch_error: Option<ServiceError> = None;
    let mut plan = match local_plan {
        Some(plan) => Some(plan),
        None => {
            if request.capability.starts_with("lean4:") {
                match cfg.local_lean.as_ref() {
                    Some(local_lean)
                        if cfg.specialized.is_some()
                            || matches!(
                                request.capability.as_str(),
                                "lean4:l1" | "lean4:l1-glue" | "lean4:l1-draft"
                            ) =>
                    {
                        match fetch_remote_lean_payload(
                            client, cfg, local_lean, &lease, &request, shutdown,
                        ) {
                            RemotePayloadFetch::Found(plan) => Some(*plan),
                            RemotePayloadFetch::MissingOrInvalid => None,
                            RemotePayloadFetch::Error(err) => {
                                fetch_error = Some(err);
                                None
                            }
                        }
                    }
                    _ => None,
                }
            } else {
                match cfg.local_runner.as_ref() {
                    Some(local_runner) => match fetch_remote_runner_payload(
                        client,
                        cfg,
                        local_runner,
                        &lease,
                        &request,
                        shutdown,
                    ) {
                        RemotePayloadFetch::Found(plan) => Some(*plan),
                        RemotePayloadFetch::MissingOrInvalid => None,
                        RemotePayloadFetch::Error(err) => {
                            fetch_error = Some(err);
                            None
                        }
                    },
                    None => None,
                }
            }
        }
    };

    // A failed transfer says nothing about local modules or the Runner.
    // Return the unstarted lease through the normal temporary decline path.
    let payload_ready = match fetch_error {
        None => Ok(()),
        Some(ServiceError::Transport) if negotiated_decline => {
            Err((false, "payload transfer failed"))
        }
        Some(err) => {
            stop_job_background(&control, &mut renewer, &mut keepalive);
            if !matches!(err, ServiceError::Unauthorized | ServiceError::Config(_))
                && shutdown.phase() != ShutdownPhase::Running
            {
                eprintln!(
                    "verifier service warning: payload fetch aborted or outcome unknown during drain (request_id={}, lease_id={}): {err}; letting lease protocol reclaim",
                    lease.request_id, lease.lease_id
                );
                return Ok(TickOutcome::Stopped);
            }
            return Err(err);
        }
    };
    if shutdown.phase() != ShutdownPhase::Running
        && (negotiated_decline || shutdown.phase() == ShutdownPhase::ForceStop)
    {
        stop_job_background(&control, &mut renewer, &mut keepalive);
        if let Some(outcome) =
            handle_pre_start_drain(renew_client, cfg, shutdown, &lease, negotiated_decline)
        {
            return Ok(outcome);
        }
    }
    // The claim may have waited longer than a sampling interval. Even a
    // missing plan must not produce a health fault while admission is frozen.
    let admission = payload_ready
        .and_then(|()| current_capacity(cfg).map_err(|why| (false, why)))
        .and_then(|fresh| {
            if control.cancelled() {
                return Err((false, "cancelled before execution"));
            }
            let need = match plan.as_mut() {
                Some(p) => plan_need(p, cfg).map_err(|why| (true, why))?,
                None => minimum,
            };
            if need
                .memory_bytes
                .saturating_add(pm_executor::capacity::DEFAULT_SAFETY_MARGIN_BYTES)
                > cfg.ledger.budget().memory_bytes
            {
                return Err((true, "task and safety margin exceed static memory budget"));
            }
            reservation
                .adjust(need, fresh.available_bytes)
                .map_err(|err| match err {
                    AdmissionError::Cpu if need.cpu_millis <= cfg.ledger.budget().cpu_millis => {
                        (false, "CPU budget temporarily occupied")
                    }
                    AdmissionError::Cpu => (true, "task exceeds static budget"),
                    // The job alone, including the safety margin, fit above.
                    AdmissionError::Memory => (false, "memory budget temporarily occupied"),
                    _ => (false, "insufficient dynamic headroom"),
                })
        });
    if let Err((permanent, why)) = admission {
        stop_job_background(&control, &mut renewer, &mut keepalive);
        match control.state.load(Ordering::Acquire) {
            RENEW_UNAUTHORIZED => return Err(ServiceError::Unauthorized),
            RENEW_LOST => return Err(ServiceError::LeaseLost),
            _ => {}
        }
        if control.expired() {
            return Err(ServiceError::LeaseLost);
        }
        if shutdown.phase() != ShutdownPhase::Running {
            if let Some(outcome) =
                handle_pre_start_drain(renew_client, cfg, shutdown, &lease, negotiated_decline)
            {
                return Ok(outcome);
            }
        }
        // The lease is bound to the configuration announced before the poll.
        // A later downgrade must never blacklist that original configuration.
        let static_error = permanent && budget == cfg.ledger.budget();
        // A local spool file can be corrected without changing the advertised
        // configuration. Keep the one-shot error, but allow the queue to retry.
        let reason = if static_error && !has_local_plan {
            "permanent"
        } else {
            "temporary"
        };
        eprintln!("verifier service decline ({reason}): {why}");
        if let Err(err) = post_lease_action(
            client,
            cfg,
            "v1/decline",
            &lease,
            json!({ "reason": reason }),
            shutdown,
            None,
        ) {
            if !matches!(err, ServiceError::Unauthorized | ServiceError::Config(_))
                && shutdown.phase() != ShutdownPhase::Running
            {
                return Ok(TickOutcome::Stopped);
            }
            return Err(err);
        }
        drop(reservation);
        if announce_capacity(
            client,
            cfg,
            active_announced_slots(cfg),
            why,
            shutdown,
            retry,
        )?
        .is_none()
            && shutdown.phase() != ShutdownPhase::Running
        {
            return Ok(TickOutcome::Stopped);
        }
        if static_error && !long_poll {
            return Err(ServiceError::Config(why));
        }
        return Ok(TickOutcome::Paused);
    }
    if shutdown.phase() != ShutdownPhase::Running
        && (negotiated_decline || shutdown.phase() == ShutdownPhase::ForceStop)
    {
        stop_job_background(&control, &mut renewer, &mut keepalive);
        if let Some(outcome) =
            handle_pre_start_drain(renew_client, cfg, shutdown, &lease, negotiated_decline)
        {
            return Ok(outcome);
        }
    }
    if let Err(err) = post_lease_action(
        client,
        cfg,
        "v1/start",
        &lease,
        json!({}),
        shutdown,
        capacity_reply.dispatch_ack.then_some(&control),
    ) {
        // NEVER call v1/decline after attempting v1/start: on transport ambiguity
        // the server may have already transitioned started = true.
        stop_job_background(&control, &mut renewer, &mut keepalive);
        eprintln!(
            "verifier service warning: v1/start failed or outcome unknown for request_id={} lease_id={} ({err}); not declining, letting lease protocol reclaim",
            lease.request_id, lease.lease_id
        );
        if !matches!(err, ServiceError::Unauthorized | ServiceError::Config(_))
            && shutdown.phase() != ShutdownPhase::Running
        {
            return Ok(TickOutcome::Stopped);
        }
        return Err(err);
    }
    // A started job can run for minutes. Its completion is a new operation.
    *retry = Retry::default();
    // Dispatch is synchronous through process-group termination and wait.
    // No task RSS is attributed from a shared cgroup sample.
    let declared = matches!(&plan, Some(Plan::Lean(p)) if !p.required_modules.is_empty());
    let out = match plan {
        Some(plan) => match dispatch_plan(plan, &request, cfg, &control) {
            Ok(out) => out,
            Err(err) => {
                // The lease is already started. Stop renewing and let it
                // expire without attributing local thread pressure to the job.
                stop_job_background(&control, &mut renewer, &mut keepalive);
                return Err(ServiceError::WatchdogUnavailable(err.kind()));
            }
        },
        None => DispatchOutcome::env_fault(None),
    };
    if !out.withdraw_modules.is_empty() {
        cfg.verified_modules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|name| !out.withdraw_modules.contains(name));
    }
    drop(reservation);

    // Dispatch may have observed expiry before a blocked renewer did.
    if control.expired() {
        stop_job_background(&control, &mut renewer, &mut keepalive);
        return Err(ServiceError::LeaseLost);
    }
    match control.state.load(Ordering::Acquire) {
        RENEW_UNAUTHORIZED => {
            stop_job_background(&control, &mut renewer, &mut keepalive);
            return Err(ServiceError::Unauthorized);
        }
        RENEW_LOST => {
            stop_job_background(&control, &mut renewer, &mut keepalive);
            return Err(ServiceError::LeaseLost);
        }
        _ => {}
    }
    if control.cancel.load(Ordering::Acquire) {
        // Cancelled by ForceStop (2nd SIGTERM, SIGINT, or drain timeout):
        // NEVER submit a false InfraFault receipt.
        stop_job_background(&control, &mut renewer, &mut keepalive);
        return Ok(TickOutcome::Stopped);
    }

    if shutdown.phase() == ShutdownPhase::ForceStop {
        eprintln!(
            "verifier service warning: force stop reached before submitting completion for request_id={} lease_id={}; letting lease protocol reconcile",
            lease.request_id, lease.lease_id
        );
        stop_job_background(&control, &mut renewer, &mut keepalive);
        return Ok(TickOutcome::Stopped);
    }

    let receipt = Receipt::from_request_and_lease(
        &request,
        &lease,
        out.outcome,
        out.failure,
        matches!(out.outcome, Outcome::Passed | Outcome::Failed),
        out.detail,
    );
    let complete_summary = CompleteLogSummary {
        request_id: receipt.request_id.clone(),
        outcome: receipt.outcome,
        failure_class: receipt.failure_class,
        elapsed_ms: out.elapsed_ms,
        detail: receipt.detail.clone(),
    };
    // Keep the renewer alive during POST /v1/complete so short lease TTLs survive
    // slow completions; mark completing so a racing 404/409 renew cannot cancel us.
    control.completing.store(true, Ordering::Release);
    let mut complete_req = client
        .post(complete_url)
        .bearer_auth(&cfg.token)
        .json(&receipt);
    if let Some(ms) = out.elapsed_ms {
        complete_req = complete_req.header(ELAPSED_MS_HEADER, ms);
    }
    if let Some(ms) = out.compile_ms {
        complete_req = complete_req.header(COMPILE_MS_HEADER, ms);
    }
    if let Some(limit) = out.memory_limit_mb {
        complete_req = complete_req.header(MEMORY_LIMIT_MB_HEADER, limit);
    }
    if let Some(kb) = out.peak_rss_kb {
        complete_req = complete_req.header(PEAK_RSS_KB_HEADER, kb);
    }
    if declared && out.failure == Some(FailureClass::Environment) && out.withdraw_modules.is_empty()
    {
        complete_req = complete_req.header("x-pm-module-fault", "none");
    }
    let outcome = retry::submit_completion(complete_req, complete_summary, &control, retry);
    stop_job_background(&control, &mut renewer, &mut keepalive);
    outcome
}

fn install_signal_handlers() -> Result<(), ServiceError> {
    DRAIN_REQUESTED.store(false, Ordering::Release);
    FORCE_STOP.store(false, Ordering::Release);
    // SAFETY: sigaction installs async-signal-safe handlers without SA_RESETHAND
    // so repeated SIGTERM reliably escalates from bounded drain to ForceStop.
    unsafe {
        for (sig, handler) in [
            (
                libc::SIGTERM,
                handle_sigterm as *const () as libc::sighandler_t,
            ),
            (
                libc::SIGINT,
                handle_sigint as *const () as libc::sighandler_t,
            ),
        ] {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = handler;
            action.sa_flags = 0;
            if libc::sigemptyset(&mut action.sa_mask) != 0 {
                return Err(ServiceError::Signal);
            }
            if libc::sigaction(sig, &action, std::ptr::null_mut()) != 0 {
                return Err(ServiceError::Signal);
            }
        }
    }
    Ok(())
}

fn run_loop(
    client: &Client,
    renew_client: &Client,
    cfg: &ServiceConfig,
    shutdown: &ShutdownControl,
) -> Result<(), ServiceError> {
    touch_heartbeat(&cfg.heartbeat_file);
    let slots = usize::from(cfg.ledger.budget().slots.max(1));
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(slots);
        for _ in 0..slots {
            let client = client.clone();
            let renew_client = renew_client.clone();
            handles.push(scope.spawn(move || {
                let mut retry = Retry::default();
                while shutdown.phase() == ShutdownPhase::Running {
                    touch_heartbeat(&cfg.heartbeat_file);
                    let tick_started = Instant::now();
                    match tick_with_retry(&client, &renew_client, cfg, shutdown, true, &mut retry) {
                        Ok(TickOutcome::Processed) => {
                            retry = Retry::default();
                        }
                        Ok(TickOutcome::Idle) => {
                            retry = Retry::default();
                            if cfg.wait_secs == 0 || tick_started.elapsed() < cfg.poll_interval {
                                sleep_interruptible(cfg.poll_interval, shutdown);
                            }
                        }
                        Ok(TickOutcome::Stopped) => break,
                        Ok(TickOutcome::Paused) => {
                            retry = Retry::default();
                            touch_heartbeat(&cfg.heartbeat_file);
                            sleep_interruptible(
                                cfg.poll_interval.max(Duration::from_secs(1)),
                                shutdown,
                            );
                        }
                        Err(ServiceError::LeaseLost) => {
                            eprintln!("verifier service warning: lease lost during execution");
                            if shutdown.phase() != ShutdownPhase::Running {
                                break;
                            }
                            retry = Retry::default();
                            // A stale lease is terminal. Avoid a hot claim/conflict loop.
                            sleep_interruptible(Duration::from_secs(1), shutdown);
                        }
                        Err(ServiceError::ProbeFailed { cooldown_secs }) => {
                            if shutdown.phase() != ShutdownPhase::Running {
                                break;
                            }
                            sleep_probe_cooldown(cooldown_secs, &cfg.heartbeat_file, shutdown);
                            retry = Retry::default();
                        }
                        Err(err) if err.is_transient() => {
                            if matches!(err, ServiceError::Disconnected | ServiceError::Transport) {
                                cfg.capacity_tracker.reset_negotiation();
                            }
                            eprintln!("{err}");
                            if shutdown.phase() != ShutdownPhase::Running {
                                break;
                            }
                            let delay = retry.delay(&err, retry::MAX_BACKOFF);
                            http_errors::sleep_with_heartbeat(delay, &cfg.heartbeat_file, shutdown);
                        }
                        Err(err) => return Err(err),
                    }
                }
                if matches!(shutdown.phase(), ShutdownPhase::Draining { .. }) {
                    announce_draining_best_effort(&renew_client, cfg, shutdown);
                }
                Ok(())
            }));
        }
        for handle in handles {
            handle.join().unwrap_or(Err(ServiceError::Unavailable(
                "worker execution slot panicked",
            )))?;
        }
        Ok(())
    })
}

pub fn run(options: Options, continuous: bool) -> Result<(), ServiceError> {
    let cfg = ServiceConfig::load(options)?;
    install_signal_handlers()?;
    let client = build_http_client(&cfg.base, Duration::from_secs(35))?;
    let renew_client = build_renew_client(&cfg.base)?;
    let shutdown = ShutdownControl::new(cfg.drain_timeout, true);

    if !continuous {
        return match tick(&client, &renew_client, &cfg, &shutdown, false)? {
            TickOutcome::Idle | TickOutcome::Processed => Ok(()),
            TickOutcome::Paused => Err(ServiceError::Unavailable(
                "local resources unavailable, retry later",
            )),
            TickOutcome::Stopped => Err(ServiceError::Unavailable("stopped before completion")),
        };
    }

    run_loop(&client, &renew_client, &cfg, &shutdown)
}
