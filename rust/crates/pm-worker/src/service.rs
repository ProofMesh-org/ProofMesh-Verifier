//! Production verifier queue worker (`--service` and `--service-once`).
//!
//! The operator pins executable paths and the local baseline. Specialized
//! Lean lanes consume data-only payloads and ignore any same-host plans.
//! Periodic `/v1/renew` keeps leases alive during long Lean or Runner jobs.
mod lanes;
mod modules;
mod plan;
#[cfg(test)]
mod tests;

use self::plan::{
    default_lean_threads, dispatch_plan, is_safe_abs_path, load_plan, LocalLeanConfig, Plan,
    RemoteLeanPayload, DEFAULT_LEAN_MEMORY_MB, DEFAULT_LEAN_TIMEOUT_SECS, MAX_LEAN_MEMORY_MB,
    MAX_LEAN_THREADS, MAX_REMOTE_PAYLOAD_BYTES, MIN_LEAN_MEMORY_MB, MIN_LEAN_THREADS,
};
use pm_verifier_contract::protocol::{
    is_valid_identifier, is_valid_sha256_hex, ExecutionLease, FailureClass, Outcome, Receipt,
    Request,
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
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const DEFAULT_POLL_MS: u64 = 1_000;
const MIN_POLL_MS: u64 = 50;
const MAX_POLL_MS: u64 = 60_000;
const DEFAULT_WAIT_SECS: u64 = 20;
const MAX_WAIT_SECS: u64 = 25;
const MAX_BACKOFF_SECS: u64 = 30;
const MAX_RENEW_SECS: u64 = 60;
const DEFAULT_RUNNER_MAX_MEM_BYTES: u64 = 4 << 30;
const MIN_RUNNER_MAX_MEM_BYTES: u64 = 64 << 20;
const MAX_RUNNER_MAX_MEM_BYTES: u64 = 64 << 30;

const RENEW_ACTIVE: u8 = 0;
const RENEW_LOST: u8 = 1;
const RENEW_UNAUTHORIZED: u8 = 2;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop(_: libc::c_int) {
    STOP.store(true, Ordering::Release);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    Config(&'static str),
    Signal,
    Transport,
    Unauthorized,
    HttpStatus(u16),
    Decode(&'static str),
    LeaseBinding,
    LeaseLost,
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(msg) => write!(f, "verifier service config error: {msg}"),
            Self::Signal => write!(
                f,
                "verifier service error: failed to install signal handler"
            ),
            Self::Transport => write!(f, "verifier service error: transport failure"),
            Self::Unauthorized => write!(f, "verifier service error: authentication rejected"),
            Self::HttpStatus(code) => write!(f, "verifier service error: HTTP status {code}"),
            Self::Decode(msg) => write!(f, "verifier service error: invalid response ({msg})"),
            Self::LeaseBinding => write!(f, "verifier service error: lease binding mismatch"),
            Self::LeaseLost => write!(f, "verifier service error: lease lost during execution"),
        }
    }
}

impl std::error::Error for ServiceError {}

impl ServiceError {
    fn is_transient(&self) -> bool {
        matches!(self, Self::Transport | Self::HttpStatus(429 | 500..=599))
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub url: Option<String>,
    pub plans: Option<PathBuf>,
    pub worker_id: Option<String>,
    pub capability: Option<String>,
    pub environment: Option<String>,
    pub poll_ms: Option<u64>,
    pub renew_secs: Option<u64>,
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
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
                .ok_or(ServiceError::Config("missing or invalid flag value"))?;
            match flag.as_str() {
                "--url" => options.url = Some(value),
                "--plans" => options.plans = Some(PathBuf::from(value)),
                "--worker-id" => options.worker_id = Some(value),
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
    capability: Option<String>,
    environment: Option<String>,
    plans: Option<PathBuf>,
    local_lean: Option<LocalLeanConfig>,
    verified_modules: std::sync::Mutex<BTreeSet<String>>,
    specialized: Option<lanes::Specialized>,
    poll_interval: Duration,
    wait_secs: u64,
    renew_interval: Option<Duration>,
    runner_allowlist: Option<BTreeSet<PathBuf>>,
    runner_max_mem_bytes: u64,
    heartbeat_file: PathBuf,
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

        let worker_id = match options.worker_id {
            Some(v) => v,
            None => match optional_env_var("PM_VERIFY_WORKER_ID")? {
                Some(v) => v,
                None if token.starts_with("pmt_") => {
                    let digest = hex::encode(Sha256::digest(token.as_bytes()));
                    format!("draft-{}", &digest[..12])
                }
                None => return Err(ServiceError::Config("missing PM_VERIFY_WORKER_ID")),
            },
        };
        if !is_valid_identifier(&worker_id) {
            return Err(ServiceError::Config("invalid worker_id"));
        }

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
        let configured_modules =
            modules::parse(optional_env_var("PM_VERIFY_LEAN_MODULES")?.as_deref())?;
        let verified_modules = if configured_modules.is_empty() {
            BTreeSet::new()
        } else {
            if capability.as_deref() != Some("lean4:l1") || environment.is_none() {
                return Err(ServiceError::Config(
                    "PM_VERIFY_LEAN_MODULES requires an explicit lean4:l1 environment",
                ));
            }
            if plans.is_some() {
                return Err(ServiceError::Config(
                    "PM_VERIFY_LEAN_MODULES cannot be used with local plans",
                ));
            }
            let local = local_lean.as_ref().ok_or(ServiceError::Config(
                "PM_VERIFY_LEAN_MODULES requires a local Lean baseline",
            ))?;
            modules::measure(local, &configured_modules)
        };
        let specialized = lanes::Specialized::load(
            capability.as_deref(),
            environment.as_deref(),
            local_lean.as_ref(),
            optional_env_var,
        )?;
        if plans.is_none() && local_lean.is_none() {
            return Err(ServiceError::Config(
                "PM_VERIFY_PLANS or complete PM_VERIFY_LEAN_* baseline required",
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

        let runner_allowlist = parse_runner_allowlist_env(env::var("PM_VERIFY_RUNNER_ALLOWLIST"))?;
        let runner_max_mem_bytes =
            parse_runner_max_mem_bytes(optional_env_var("PM_VERIFY_RUNNER_MAX_MEM_BYTES")?)?;
        let heartbeat_file = crate::resolve_heartbeat_path();
        if !is_safe_abs_path(&heartbeat_file) {
            return Err(ServiceError::Config("absolute heartbeat path required"));
        }

        Ok(Self {
            base,
            token,
            worker_id,
            capability,
            environment,
            plans,
            local_lean,
            verified_modules: std::sync::Mutex::new(verified_modules),
            specialized,
            poll_interval: Duration::from_millis(poll_ms),
            wait_secs,
            renew_interval: renew_secs.map(Duration::from_secs),
            runner_allowlist,
            runner_max_mem_bytes,
            heartbeat_file,
        })
    }
}

fn load_worker_token() -> Result<String, ServiceError> {
    let raw = match optional_env_var("PM_VERIFY_WORKER_TOKEN")? {
        Some(val) => val,
        None => {
            let path_raw = optional_env_var("PM_VERIFY_WORKER_TOKEN_FILE")?.ok_or(
                ServiceError::Config("missing or invalid PM_VERIFY_WORKER_TOKEN"),
            )?;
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

fn optional_env_var(name: &'static str) -> Result<Option<String>, ServiceError> {
    match env::var(name) {
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(ServiceError::Config("non-UTF-8 env var")),
        Ok(v) if v.is_empty() => Ok(None),
        Ok(v) => Ok(Some(v)),
    }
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
    let threads = match threads_raw {
        Some(raw) => raw
            .parse::<u16>()
            .map_err(|_| ServiceError::Config("invalid PM_VERIFY_LEAN_THREADS"))?,
        None => default_lean_threads(),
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
        threads,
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
    configured == claimed
        || (matches!(configured, "lean4:l1" | "lean4:l1-glue") && claimed == "lean4:l1-draft")
}

fn check_status(
    resp: reqwest::blocking::Response,
) -> Result<reqwest::blocking::Response, ServiceError> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    match status.as_u16() {
        401 | 403 => Err(ServiceError::Unauthorized),
        code => Err(ServiceError::HttpStatus(code)),
    }
}

fn compute_renew_interval(lease: &ExecutionLease, override_interval: Option<Duration>) -> Duration {
    override_interval.unwrap_or_else(|| {
        let ttl = lease.expires_at.saturating_sub(lease.acquired_at);
        let max_safe = if ttl > 1 { ttl - 1 } else { 1 };
        let secs = (ttl / 3).clamp(1, 40).min(max_safe);
        Duration::from_secs(secs)
    })
}

fn should_stop(stop: &AtomicBool) -> bool {
    STOP.load(Ordering::Acquire) || stop.load(Ordering::Acquire)
}

struct RenewControl {
    done: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
    state: Arc<AtomicU8>,
    stop: Arc<AtomicBool>,
}

impl RenewControl {
    fn new(stop: Arc<AtomicBool>) -> Self {
        Self {
            done: Arc::new(AtomicBool::new(false)),
            cancel: Arc::new(AtomicBool::new(false)),
            state: Arc::new(AtomicU8::new(RENEW_ACTIVE)),
            stop,
        }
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
) -> thread::JoinHandle<()> {
    let request_id = lease.request_id.clone();
    let lease_id = lease.lease_id.clone();
    let worker_id = lease.worker_id.clone();
    let epoch = lease.epoch;
    let attempt = lease.attempt;
    let done = control.done.clone();
    let cancel = control.cancel.clone();
    let state = control.state.clone();
    let stop = control.stop.clone();
    thread::spawn(move || {
        let mut next_renew = Instant::now() + interval;
        while !done.load(Ordering::Acquire) {
            if should_stop(&stop) {
                cancel.store(true, Ordering::Release);
                break;
            }
            if Instant::now() >= next_renew {
                let res = client
                    .post(renew_url.clone())
                    .bearer_auth(&token)
                    .json(&json!({ "request_id": request_id, "lease_id": lease_id }))
                    .send();
                match res {
                    Ok(resp) if resp.status().is_success() => {
                        let valid = resp.json::<ExecutionLease>().ok().is_some_and(|renewed| {
                            renewed.validate().is_ok()
                                && renewed.lease_id == lease_id
                                && renewed.request_id == request_id
                                && renewed.worker_id == worker_id
                                && renewed.epoch == epoch
                                && renewed.attempt == attempt
                        });
                        if !valid {
                            state.store(RENEW_LOST, Ordering::Release);
                            cancel.store(true, Ordering::Release);
                            break;
                        }
                        touch_heartbeat(&heartbeat_file);
                    }
                    Ok(resp) if matches!(resp.status().as_u16(), 401 | 403) => {
                        state.store(RENEW_UNAUTHORIZED, Ordering::Release);
                        cancel.store(true, Ordering::Release);
                        break;
                    }
                    Ok(resp) if matches!(resp.status().as_u16(), 404 | 409) => {
                        state.store(RENEW_LOST, Ordering::Release);
                        cancel.store(true, Ordering::Release);
                        break;
                    }
                    Ok(_) | Err(_) => {
                        eprintln!("verifier service warning: transient lease renewal failure");
                    }
                }
                next_renew = Instant::now() + interval;
            }
            thread::sleep(Duration::from_millis(50));
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TickOutcome {
    Idle,
    Processed,
    Stopped,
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
) -> RemotePayloadFetch {
    let Ok(url) = cfg.base.join("v1/payload") else {
        return RemotePayloadFetch::Error(ServiceError::Config("invalid payload endpoint"));
    };
    let resp = match client
        .post(url)
        .bearer_auth(&cfg.token)
        .json(&json!({
            "request_id": lease.request_id,
            "lease_id": lease.lease_id,
        }))
        .send()
    {
        Ok(resp) => resp,
        Err(_) => return RemotePayloadFetch::Error(ServiceError::Transport),
    };
    match resp.status().as_u16() {
        200 => {}
        401 | 403 => return RemotePayloadFetch::Error(ServiceError::Unauthorized),
        409 => return RemotePayloadFetch::Error(ServiceError::LeaseLost),
        404 => return RemotePayloadFetch::MissingOrInvalid,
        code => return RemotePayloadFetch::Error(ServiceError::HttpStatus(code)),
    }
    let mut raw = Vec::new();
    if resp
        .take(MAX_REMOTE_PAYLOAD_BYTES + 1)
        .read_to_end(&mut raw)
        .is_err()
        || raw.len() as u64 > MAX_REMOTE_PAYLOAD_BYTES
    {
        return RemotePayloadFetch::MissingOrInvalid;
    }
    let Ok(payload) = serde_json::from_slice::<RemoteLeanPayload>(&raw) else {
        return RemotePayloadFetch::MissingOrInvalid;
    };
    if payload.request != *request {
        return RemotePayloadFetch::MissingOrInvalid;
    }
    RemotePayloadFetch::Found(Box::new(Plan::Lean(local_lean.build_plan(payload))))
}

fn tick(
    client: &Client,
    cfg: &ServiceConfig,
    stop: &Arc<AtomicBool>,
    long_poll: bool,
) -> Result<TickOutcome, ServiceError> {
    if should_stop(stop) {
        return Ok(TickOutcome::Stopped);
    }
    let claim_url = cfg
        .base
        .join("v1/claim")
        .map_err(|_| ServiceError::Config("invalid claim endpoint"))?;
    let renew_url = cfg
        .base
        .join("v1/renew")
        .map_err(|_| ServiceError::Config("invalid renew endpoint"))?;
    let complete_url = cfg
        .base
        .join("v1/complete")
        .map_err(|_| ServiceError::Config("invalid complete endpoint"))?;

    let mut claim = client.post(claim_url);
    if cfg.specialized.is_some() {
        claim = claim
            .header(
                "x-pm-capability",
                cfg.capability.as_deref().unwrap_or_default(),
            )
            .header(
                "x-pm-environment",
                cfg.environment.as_deref().unwrap_or_default(),
            )
            .header("x-pm-worker-id", &cfg.worker_id);
    } else {
        claim = claim.header("x-pm-capabilities", "allow-sorry,probe");
    }
    let modules_header = modules::header(
        &cfg.verified_modules
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
    );
    if !modules_header.is_empty() {
        // Bind the measured modules to the same explicit capability and environment.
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
    let wait_enabled = long_poll && cfg.wait_secs > 0;
    if wait_enabled {
        claim = claim.header("x-pm-wait-secs", cfg.wait_secs.to_string());
    }
    let claim_req = claim.bearer_auth(&cfg.token);
    let claim_resp = if wait_enabled {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(claim_req.send());
        });
        loop {
            if should_stop(stop) {
                return Ok(TickOutcome::Stopped);
            }
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(Ok(resp)) => break resp,
                Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    if should_stop(stop) {
                        return Ok(TickOutcome::Stopped);
                    }
                    return Err(ServiceError::Transport);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
            }
        }
    } else {
        claim_req.send().map_err(|_| ServiceError::Transport)?
    };
    let claim_resp = check_status(claim_resp)?;
    let Some(Claim { lease, request }) = claim_resp
        .json::<Option<Claim>>()
        .map_err(|_| ServiceError::Decode("claim"))?
    else {
        return Ok(TickOutcome::Idle);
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

    let control = RenewControl::new(stop.clone());
    let renewer = spawn_lease_renewer(
        client.clone(),
        renew_url,
        cfg.token.clone(),
        &lease,
        compute_renew_interval(&lease, cfg.renew_interval),
        cfg.heartbeat_file.clone(),
        &control,
    );

    // Specialized lanes always fetch data only. Even a stale same-host plan
    // may not replace the admitted toolkit, baseline or compiler.
    let local_plan = if cfg.specialized.is_some() {
        None
    } else {
        cfg.plans
            .as_deref()
            .and_then(|dir| load_plan(dir, &request.request_id))
    };
    let mut fetch_error: Option<ServiceError> = None;
    let plan = match local_plan {
        Some(plan) => Some(plan),
        None => match cfg.local_lean.as_ref() {
            Some(local_lean)
                if cfg.specialized.is_some()
                    || matches!(
                        request.capability.as_str(),
                        "lean4:l1" | "lean4:l1-glue" | "lean4:l1-draft"
                    ) =>
            {
                match fetch_remote_lean_payload(client, cfg, local_lean, &lease, &request) {
                    RemotePayloadFetch::Found(plan) => Some(*plan),
                    RemotePayloadFetch::MissingOrInvalid => None,
                    RemotePayloadFetch::Error(err) => {
                        fetch_error = Some(err);
                        None
                    }
                }
            }
            _ => None,
        },
    };

    let used_modules = match &plan {
        Some(Plan::Lean(p)) => p.required_modules.clone(),
        _ => BTreeSet::new(),
    };
    let (outcome, failure, detail) = match (&fetch_error, plan) {
        (Some(_), _) => (Outcome::InfraFault, Some(FailureClass::Environment), None),
        (None, Some(plan)) => dispatch_plan(plan, &request, cfg, &control.cancel),
        (None, None) => (Outcome::InfraFault, Some(FailureClass::Environment), None),
    };

    if !used_modules.is_empty()
        && outcome == Outcome::InfraFault
        && failure == Some(FailureClass::Environment)
    {
        cfg.verified_modules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|name| !used_modules.contains(name));
    }
    control.done.store(true, Ordering::Release);
    let _ = renewer.join();

    if let Some(err) = fetch_error {
        return Err(err);
    }

    match control.state.load(Ordering::Acquire) {
        RENEW_UNAUTHORIZED => return Err(ServiceError::Unauthorized),
        RENEW_LOST => return Err(ServiceError::LeaseLost),
        _ => {}
    }
    if should_stop(stop) && control.cancel.load(Ordering::Acquire) {
        return Ok(TickOutcome::Stopped);
    }

    let receipt = Receipt::from_request_and_lease(
        &request,
        &lease,
        outcome,
        failure,
        matches!(outcome, Outcome::Passed | Outcome::Failed),
        detail,
    );
    let complete_resp = client
        .post(complete_url)
        .bearer_auth(&cfg.token)
        .json(&receipt)
        .send()
        .map_err(|_| ServiceError::Transport)?;
    if complete_resp.status().as_u16() == 409 {
        return Err(ServiceError::LeaseLost);
    }
    let _ = check_status(complete_resp)?;
    Ok(TickOutcome::Processed)
}

fn sleep_interruptible(duration: Duration, stop: &AtomicBool) {
    let deadline = Instant::now() + duration;
    while !should_stop(stop) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let step = (deadline - now).min(Duration::from_millis(50));
        thread::sleep(step);
    }
}

fn install_signal_handlers() -> Result<(), ServiceError> {
    STOP.store(false, Ordering::Release);
    // SAFETY: handle_stop only sets a lock-free atomic flag.
    unsafe {
        for sig in [libc::SIGTERM, libc::SIGINT] {
            if libc::signal(sig, handle_stop as *const () as libc::sighandler_t) == libc::SIG_ERR {
                return Err(ServiceError::Signal);
            }
        }
    }
    Ok(())
}

fn run_loop(
    client: &Client,
    cfg: &ServiceConfig,
    stop: &Arc<AtomicBool>,
) -> Result<(), ServiceError> {
    touch_heartbeat(&cfg.heartbeat_file);
    let mut backoff = cfg.poll_interval;
    while !should_stop(stop) {
        touch_heartbeat(&cfg.heartbeat_file);
        match tick(client, cfg, stop, true) {
            Ok(TickOutcome::Processed) => {
                backoff = cfg.poll_interval;
            }
            Ok(TickOutcome::Idle) => {
                backoff = cfg.poll_interval;
                if cfg.wait_secs == 0 {
                    sleep_interruptible(cfg.poll_interval, stop);
                }
            }
            Ok(TickOutcome::Stopped) => break,
            Err(ServiceError::LeaseLost) => {
                eprintln!("verifier service warning: lease lost during execution");
                backoff = cfg.poll_interval;
            }
            Err(err) if err.is_transient() => {
                eprintln!("{err}");
                sleep_interruptible(backoff, stop);
                backoff = (backoff * 2).min(Duration::from_secs(MAX_BACKOFF_SECS));
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

pub fn run(options: Options, continuous: bool) -> Result<(), ServiceError> {
    let cfg = ServiceConfig::load(options)?;
    install_signal_handlers()?;
    let client = Client::builder()
        .timeout(Duration::from_secs(35))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| ServiceError::Transport)?;
    let stop = Arc::new(AtomicBool::new(false));

    if !continuous {
        let _ = tick(&client, &cfg, &stop, false)?;
        return Ok(());
    }

    run_loop(&client, &cfg, &stop)
}
