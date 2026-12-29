//! Standalone unified authenticated v1 verifier queue server.
//!
//! Supports both:
//! - Single-listener dedicated lane mode (`PM_VERIFY_BIND` only, e.g. AXIOMS/L2/BUILD/CERTIFICATE)
//! - Dual-listener unified L1 pool mode (`PM_VERIFY_BIND` loopback internal +
//!   `PM_VERIFY_WORKER_BIND` worker-only port behind TLS proxy) with live Host
//!   PAT verification, in-memory `lean4:l1-draft` queue, anti-self-verification,
//!   negative-canary 0ms quarantine, and transitional `/v1/draft/*` compatibility.

mod auth;
mod canary;
mod compat_draft;
mod draft_queue;
mod http;
mod payload;
mod quarantine;
mod registry;
mod scheduler;
mod signing;
mod telemetry;
#[cfg(test)]
mod tests;

use crate::{
    auth::{Authenticator, PatHostAuth, StaticWorkerAuth},
    draft_queue::DraftQueue,
    http::{
        build_internal_router, build_router, build_worker_router, prune_settled_queue_entries, App,
        Config, DEFAULT_MAX_RETAINED_JOBS, DEFAULT_MIN_QUERY_GRACE_SECS, DEFAULT_RETENTION_SECS,
    },
    payload::{PayloadStore, RunnerPayloadStore},
    quarantine::QuarantineStore,
    registry::WorkerRegistry,
    signing::ReceiptSigner,
};
use axum::Router;
use pm_verifier_contract::{
    lean::LeanLane,
    protocol::is_valid_identifier,
    queue::{JobState, QueueStore},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env, fmt,
    future::Future,
    net::SocketAddr,
    path::{Component, PathBuf},
    process::ExitCode,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{Notify, Semaphore},
    time::timeout,
};
use tower::ServiceExt;

const DEFAULT_BIND: &str = "127.0.0.1:8791";
const DEFAULT_LEASE_TTL_SECS: u64 = 120;
const MIN_LEASE_TTL_SECS: u64 = 5;
const MAX_LEASE_TTL_SECS: u64 = 3_600;
const DEFAULT_CANARY_INTERVAL: u64 = 10;
const MAX_INTERNAL_CONNECTIONS: usize = 256;
const DEFAULT_MAX_WORKER_CONNECTIONS: usize = 2_560; // 2048 workers + 512 control-plane reserve
const MIN_WORKER_CONNECTIONS: usize = 128;
const MAX_WORKER_CONNECTIONS_LIMIT: usize = 8_192;
const MAX_BLOCKING_SLOTS: usize = 16;
// Exceeds max long-poll window (25s) with comfortable margin.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(40);
const DEFAULT_MAX_QUEUE_WAIT_SECS: u64 = 86_400;
const BACKGROUND_PRUNE_INTERVAL: Duration = Duration::from_secs(600);

#[derive(Debug)]
enum StartupError {
    MissingOrInvalidSecret(&'static str),
    DuplicateCredentials,
    InvalidStateDir,
    InvalidIdentifier(&'static str),
    InvalidConfig(&'static str),
    InvalidBindAddr,
    NonLoopbackRefused(SocketAddr),
    BindFailed(std::io::Error),
}

impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingOrInvalidSecret(name) => {
                write!(
                    f,
                    "missing or invalid secret {name} (require >=32 ASCII graphic bytes)"
                )
            }
            Self::DuplicateCredentials => {
                write!(f, "all configured secrets and receipt key must be distinct")
            }
            Self::InvalidStateDir => {
                write!(
                    f,
                    "PM_VERIFY_STATE must be an existing absolute directory without '..'"
                )
            }
            Self::InvalidIdentifier(name) => write!(f, "missing or invalid identifier {name}"),
            Self::InvalidConfig(msg) => write!(f, "invalid configuration: {msg}"),
            Self::InvalidBindAddr => write!(f, "invalid bind socket address"),
            Self::NonLoopbackRefused(addr) => write!(
                f,
                "refusing plaintext HTTP bind on non-loopback address {addr}; set PM_VERIFY_ALLOW_NON_LOOPBACK=1 behind TLS proxy to opt in"
            ),
            Self::BindFailed(err) => write!(f, "failed to bind TCP listener: {err}"),
        }
    }
}

impl std::error::Error for StartupError {}

fn read_secret(name: &'static str) -> Result<String, StartupError> {
    env::var(name)
        .ok()
        .filter(|s| {
            s.len() >= 32 && s.bytes().all(|b| b.is_ascii_graphic()) && !s.starts_with("pmt_")
        })
        .ok_or(StartupError::MissingOrInvalidSecret(name))
}

fn read_optional_secret(name: &'static str) -> Result<Option<String>, StartupError> {
    match env::var(name) {
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(StartupError::MissingOrInvalidSecret(name)),
        Ok(s) if s.trim().is_empty() => Ok(None),
        Ok(s)
            if s.len() >= 32
                && s.bytes().all(|b| b.is_ascii_graphic())
                && !s.starts_with("pmt_") =>
        {
            Ok(Some(s))
        }
        Ok(_) => Err(StartupError::MissingOrInvalidSecret(name)),
    }
}

fn read_identifier(name: &'static str) -> Result<String, StartupError> {
    env::var(name)
        .ok()
        .filter(|s| is_valid_identifier(s))
        .ok_or(StartupError::InvalidIdentifier(name))
}

fn read_optional_identifier(name: &'static str) -> Result<Option<String>, StartupError> {
    match env::var(name) {
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(StartupError::InvalidIdentifier(name)),
        Ok(val) if val.trim().is_empty() => Ok(None),
        Ok(val) if is_valid_identifier(&val) => Ok(Some(val)),
        Ok(_) => Err(StartupError::InvalidIdentifier(name)),
    }
}

fn read_optional_trimmed(name: &'static str) -> Result<Option<String>, StartupError> {
    match env::var(name) {
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(StartupError::InvalidConfig(name)),
        Ok(val) => {
            let trimmed = val.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
    }
}

fn parse_bool_flag(
    raw: Option<&str>,
    default: bool,
    name: &'static str,
) -> Result<bool, StartupError> {
    match raw {
        None | Some("") => Ok(default),
        Some("0") => Ok(false),
        Some("1") => Ok(true),
        Some(_) => Err(StartupError::InvalidConfig(name)),
    }
}

fn validate_bind_addr(addr: SocketAddr, allow_non_loopback: bool) -> Result<(), StartupError> {
    if !addr.ip().is_loopback() && !allow_non_loopback {
        return Err(StartupError::NonLoopbackRefused(addr));
    }
    Ok(())
}

fn validate_loopback_host_url(raw: &str) -> Result<String, StartupError> {
    let url = reqwest::Url::parse(raw)
        .map_err(|_| StartupError::InvalidConfig("invalid PM_VERIFY_HOST_URL"))?;
    let local = matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
    if url.scheme() != "http"
        || !local
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(StartupError::InvalidConfig(
            "PM_VERIFY_HOST_URL must be a loopback HTTP origin (http://127.0.0.1:PORT)",
        ));
    }
    Ok(url.origin().ascii_serialization())
}

fn parse_lease_ttl(raw: Option<&str>) -> Result<u64, StartupError> {
    match raw {
        None | Some("") => Ok(DEFAULT_LEASE_TTL_SECS),
        Some(val) => {
            let secs = val.parse::<u64>().map_err(|_| {
                StartupError::InvalidConfig("PM_VERIFY_LEASE_TTL_SECS must be an integer")
            })?;
            if !(MIN_LEASE_TTL_SECS..=MAX_LEASE_TTL_SECS).contains(&secs) {
                return Err(StartupError::InvalidConfig(
                    "PM_VERIFY_LEASE_TTL_SECS out of allowed range [5, 3600]",
                ));
            }
            Ok(secs)
        }
    }
}

fn parse_u64_env(name: &'static str, default: u64, max: u64) -> Result<u64, StartupError> {
    match read_optional_trimmed(name)? {
        None => Ok(default),
        Some(raw) => {
            let v = raw
                .parse::<u64>()
                .map_err(|_| StartupError::InvalidConfig(name))?;
            if v > max {
                return Err(StartupError::InvalidConfig(name));
            }
            Ok(v)
        }
    }
}

fn parse_min_query_grace(raw: Option<&str>, retention_secs: u64) -> Result<u64, StartupError> {
    let secs = match raw {
        None => DEFAULT_MIN_QUERY_GRACE_SECS,
        Some(raw) => raw.parse::<u64>().map_err(|_| {
            StartupError::InvalidConfig("PM_VERIFY_MIN_QUERY_GRACE_SECS must be an integer")
        })?,
    };
    if !(1..=3600).contains(&secs) || (retention_secs > 0 && secs > retention_secs) {
        return Err(StartupError::InvalidConfig(
            "PM_VERIFY_MIN_QUERY_GRACE_SECS must be 1..=3600 and cannot exceed a nonzero PM_VERIFY_RETENTION_SECS",
        ));
    }
    Ok(secs)
}

/// Resolve the canonical `PM_VERIFY_QUARANTINE_TOKEN` with deprecated fallback
/// to `PM_VERIFY_HOST_CALLBACK_TOKEN`. Fails closed if both are set to different
/// values, or if `host_url_configured` is true without a valid >=32-char token.
fn resolve_quarantine_token(
    canonical: Option<String>,
    deprecated: Option<String>,
    host_url_configured: bool,
) -> Result<(Option<String>, bool), StartupError> {
    let (token, used_deprecated) = match (canonical, deprecated) {
        (Some(a), Some(b)) => {
            if !bool::from(a.as_bytes().ct_eq(b.as_bytes())) {
                return Err(StartupError::InvalidConfig(
                    "PM_VERIFY_QUARANTINE_TOKEN and deprecated PM_VERIFY_HOST_CALLBACK_TOKEN are both set with different values",
                ));
            }
            (Some(a), false)
        }
        (Some(a), None) => (Some(a), false),
        (None, Some(b)) => (Some(b), true),
        (None, None) => (None, false),
    };
    if host_url_configured && token.is_none() {
        return Err(StartupError::MissingOrInvalidSecret(
            "PM_VERIFY_QUARANTINE_TOKEN",
        ));
    }
    Ok((token, used_deprecated))
}

#[cfg(unix)]
fn clamp_worker_connections_to_nofile(requested: usize) -> usize {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0
        && rlim.rlim_cur != libc::RLIM_INFINITY
    {
        // Reserve FDs for internal listener, loopback PatHostAuth pool, queue/temp files, stdio.
        let reserve = MAX_INTERNAL_CONNECTIONS + 256;
        let safe_cap = (rlim.rlim_cur as usize)
            .saturating_sub(reserve)
            .max(MIN_WORKER_CONNECTIONS);
        if requested > safe_cap {
            eprintln!(
                "pm-verifier-server: warning: clamping max_worker_connections from {requested} to {safe_cap} due to RLIMIT_NOFILE={}; raise LimitNOFILE=16384",
                rlim.rlim_cur
            );
            return safe_cap;
        }
    }
    requested
}

#[cfg(not(unix))]
fn clamp_worker_connections_to_nofile(requested: usize) -> usize {
    requested
}

fn parse_max_worker_connections(raw: Option<&str>) -> Result<usize, StartupError> {
    let requested = match raw {
        None | Some("") => DEFAULT_MAX_WORKER_CONNECTIONS,
        Some(val) => {
            let n = val.parse::<usize>().map_err(|_| {
                StartupError::InvalidConfig("PM_VERIFY_MAX_CONNECTIONS must be an integer")
            })?;
            if !(MIN_WORKER_CONNECTIONS..=MAX_WORKER_CONNECTIONS_LIMIT).contains(&n) {
                return Err(StartupError::InvalidConfig(
                    "PM_VERIFY_MAX_CONNECTIONS out of allowed range [128, 8192]",
                ));
            }
            n
        }
    };
    Ok(clamp_worker_connections_to_nofile(requested))
}

fn compute_max_long_polls(max_worker_connections: usize) -> usize {
    max_worker_connections
        .saturating_sub((max_worker_connections / 4).max(32))
        .clamp(1, crate::registry::MAX_WORKERS)
}

struct LoadedServer {
    cfg: App,
    internal_addr: SocketAddr,
    worker_addr: Option<SocketAddr>,
    allow_non_loopback: bool,
    max_worker_connections: usize,
}

fn load_config() -> Result<LoadedServer, StartupError> {
    let host_token = read_secret("PM_VERIFY_SUBMIT_TOKEN")?;
    let key = read_secret("PM_VERIFY_RECEIPT_KEY")?;
    let worker_token = read_optional_secret("PM_VERIFY_WORKER_TOKEN")?;
    let host_url_raw = read_optional_trimmed("PM_VERIFY_HOST_URL")?;
    let (host_callback_token, used_deprecated_cb_env) = resolve_quarantine_token(
        read_optional_secret("PM_VERIFY_QUARANTINE_TOKEN")?,
        read_optional_secret("PM_VERIFY_HOST_CALLBACK_TOKEN")?,
        host_url_raw.is_some(),
    )?;
    if used_deprecated_cb_env {
        eprintln!(
            "pm-verifier-server: warning: PM_VERIFY_HOST_CALLBACK_TOKEN is deprecated; migrate to PM_VERIFY_QUARANTINE_TOKEN"
        );
    }

    let mut secrets = BTreeSet::new();
    for s in [&host_token, &key]
        .into_iter()
        .chain(worker_token.as_ref())
        .chain(host_callback_token.as_ref())
    {
        if !secrets.insert(s.as_str()) {
            return Err(StartupError::DuplicateCredentials);
        }
    }

    let dir = PathBuf::from(env::var_os("PM_VERIFY_STATE").ok_or(StartupError::InvalidStateDir)?);
    if !dir.is_absolute()
        || dir.components().any(|c| matches!(c, Component::ParentDir))
        || !dir.is_dir()
    {
        return Err(StartupError::InvalidStateDir);
    }

    let cap = read_identifier("PM_VERIFY_CAPABILITY")?;
    let environment = read_identifier("PM_VERIFY_ENVIRONMENT")?;
    if cap.starts_with("lean4:") && LeanLane::from_scope(&cap, &environment).is_none() {
        return Err(StartupError::InvalidConfig(
            "unsupported Lean capability or unsigned build tier",
        ));
    }

    let is_l1_pool =
        cap == "lean4:l1" && LeanLane::from_scope(&cap, &environment) == Some(LeanLane::L1);

    let pat_host = match host_url_raw {
        Some(raw) => {
            if !is_l1_pool {
                return Err(StartupError::InvalidConfig(
                    "PM_VERIFY_HOST_URL participant PAT auth is only permitted for lean4:l1 queues",
                ));
            }
            let origin = validate_loopback_host_url(&raw)?;
            Some(PatHostAuth::new(origin).map_err(StartupError::InvalidConfig)?)
        }
        None => None,
    };

    let worker_id_opt = read_optional_identifier("PM_VERIFY_WORKER_ID")?;
    let static_worker = match (worker_token, worker_id_opt) {
        (Some(tok), Some(wid)) => Some(StaticWorkerAuth {
            token_sha256: Sha256::digest(tok).into(),
            worker_id: wid,
        }),
        (Some(_), None) => return Err(StartupError::InvalidIdentifier("PM_VERIFY_WORKER_ID")),
        (None, Some(_)) => {
            return Err(StartupError::MissingOrInvalidSecret(
                "PM_VERIFY_WORKER_TOKEN",
            ))
        }
        (None, None) => {
            if pat_host.is_none() {
                return Err(StartupError::MissingOrInvalidSecret(
                    "PM_VERIFY_WORKER_TOKEN",
                ));
            }
            None
        }
    };

    let kid = read_optional_identifier("PM_VERIFY_RECEIPT_KEY_ID")?;
    let lease_ttl_secs =
        parse_lease_ttl(read_optional_trimmed("PM_VERIFY_LEASE_TTL_SECS")?.as_deref())?;
    let allow_non_loopback = parse_bool_flag(
        read_optional_trimmed("PM_VERIFY_ALLOW_NON_LOOPBACK")?.as_deref(),
        false,
        "PM_VERIFY_ALLOW_NON_LOOPBACK must be '0' or '1'",
    )?;
    let allow_self_verify = parse_bool_flag(
        read_optional_trimmed("PM_VERIFY_ALLOW_SELF_VERIFY")?.as_deref(),
        false,
        "PM_VERIFY_ALLOW_SELF_VERIFY must be '0' or '1'",
    )?;
    let enable_draft_compat = parse_bool_flag(
        read_optional_trimmed("PM_VERIFY_ENABLE_DRAFT_COMPAT")?.as_deref(),
        pat_host.is_some(),
        "PM_VERIFY_ENABLE_DRAFT_COMPAT must be '0' or '1'",
    )?;
    if enable_draft_compat && !is_l1_pool {
        return Err(StartupError::InvalidConfig(
            "PM_VERIFY_ENABLE_DRAFT_COMPAT requires lean4:l1 capability",
        ));
    }

    let canary_interval = parse_u64_env(
        "PM_VERIFY_CANARY_INTERVAL",
        if pat_host.is_some() {
            DEFAULT_CANARY_INTERVAL
        } else {
            0
        },
        10_000,
    )?;
    let max_queue_wait_secs = parse_u64_env(
        "PM_VERIFY_MAX_QUEUE_WAIT_SECS",
        DEFAULT_MAX_QUEUE_WAIT_SECS,
        365 * 86_400,
    )?;
    if max_queue_wait_secs == 0 {
        return Err(StartupError::InvalidConfig(
            "PM_VERIFY_MAX_QUEUE_WAIT_SECS must be positive",
        ));
    }
    let retention_secs = parse_u64_env(
        "PM_VERIFY_RETENTION_SECS",
        DEFAULT_RETENTION_SECS,
        365 * 86_400,
    )?;
    let min_query_grace_secs = parse_min_query_grace(
        read_optional_trimmed("PM_VERIFY_MIN_QUERY_GRACE_SECS")?.as_deref(),
        retention_secs,
    )?;
    let max_worker_connections = parse_max_worker_connections(
        read_optional_trimmed("PM_VERIFY_MAX_CONNECTIONS")?.as_deref(),
    )?;
    let max_long_polls = compute_max_long_polls(max_worker_connections);

    let internal_addr: SocketAddr = read_optional_trimmed("PM_VERIFY_BIND")?
        .unwrap_or_else(|| DEFAULT_BIND.to_owned())
        .parse()
        .map_err(|_| StartupError::InvalidBindAddr)?;
    validate_bind_addr(internal_addr, allow_non_loopback)?;

    let worker_addr: Option<SocketAddr> = match read_optional_trimmed("PM_VERIFY_WORKER_BIND")? {
        Some(raw) => {
            let addr: SocketAddr = raw.parse().map_err(|_| StartupError::InvalidBindAddr)?;
            validate_bind_addr(addr, allow_non_loopback)?;
            if addr == internal_addr {
                return Err(StartupError::InvalidConfig(
                    "PM_VERIFY_WORKER_BIND must differ from PM_VERIFY_BIND",
                ));
            }
            Some(addr)
        }
        None => None,
    };

    let signer =
        ReceiptSigner::new(&dir, key.into_bytes(), kid).map_err(StartupError::InvalidConfig)?;
    let quarantine = QuarantineStore::load(&dir)
        .map_err(|_| StartupError::InvalidConfig("failed to load quarantined.json"))?;
    let queue = QueueStore::in_state_dir(&dir);
    let payloads = PayloadStore::new(&dir);
    let runner_payloads = RunnerPayloadStore::new(&dir);

    // Recover submitter metadata and sweep any orphan sidecars under FileLockGuard.
    // Required modules are bound to the durable queue record and must agree with
    // the corresponding sidecar.
    let mut registry = WorkerRegistry::default();
    registry.scheduler.trusted_reserved_slots =
        parse_u64_env("PM_VERIFY_TRUSTED_RESERVED_SLOTS", 1, u64::MAX)?;
    queue
        .read(|q| {
            let mut live_payloads = BTreeSet::new();
            for job in q.jobs.values() {
                if matches!(job.state, JobState::Queued | JobState::Leased) {
                    live_payloads.insert(job.request.request_id.clone());
                    if let Some(payload) = payloads.load_for_job(job)? {
                        let id = &job.request.request_id;
                        registry.record_submitter(id, payload.submitter_member_id.as_deref());
                        registry
                            .affinity_keys
                            .insert(id.clone(), scheduler::AffinityKey::from_payload(&payload));
                    }
                    let _ = runner_payloads.load(&job.request)?;
                }
            }
            let live_receipts: BTreeSet<String> = q.receipts.keys().cloned().collect();
            payloads.gc_orphans(&live_payloads);
            runner_payloads.gc_orphans(&live_payloads);
            signer.gc_orphans(&live_receipts);
            Ok(())
        })
        .map_err(|_| StartupError::InvalidConfig("failed to restore queue metadata"))?;

    let auth = Authenticator::new(Sha256::digest(host_token).into(), static_worker, pat_host);
    let cfg = Arc::new(Config {
        queue,
        payloads,
        runner_payloads,
        signer,
        auth,
        cap,
        environment,
        lease_ttl_secs,
        allow_self_verify,
        canary_interval,
        retention_secs,
        min_query_grace_secs,
        max_queue_wait_secs,
        max_retained_jobs: DEFAULT_MAX_RETAINED_JOBS,
        enable_draft_compat,
        host_callback_token,
        slots: Arc::new(Semaphore::new(MAX_BLOCKING_SLOTS)),
        long_poll_slots: Arc::new(Semaphore::new(max_long_polls)),
        draft_queue: Mutex::new(DraftQueue::default()),
        registry: Mutex::new(registry),
        quarantine,
        notify_trusted: Notify::new(),
        notify_draft: Notify::new(),
        shutdown: Arc::new(Notify::new()),
        shutting_down: AtomicBool::new(false),
    });
    Ok(LoadedServer {
        cfg,
        internal_addr,
        worker_addr,
        allow_non_loopback,
        max_worker_connections,
    })
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

pub(crate) async fn serve(
    listener: TcpListener,
    router: Router,
    max_connections: usize,
    shutdown: impl Future<Output = ()>,
) {
    let max_connections = max_connections.max(1);
    let slots = Arc::new(Semaphore::new(max_connections));
    tokio::pin!(shutdown);
    loop {
        let permit = tokio::select! {
            biased;
            _ = &mut shutdown => break,
            res = slots.clone().acquire_owned() => match res {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let accepted = tokio::select! {
            biased;
            _ = &mut shutdown => {
                drop(permit);
                break;
            }
            res = listener.accept() => res,
        };
        let Ok((socket, _)) = accepted else {
            drop(permit);
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                _ = tokio::time::sleep(Duration::from_millis(100)) => continue,
            }
        };
        let app = router.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = hyper::service::service_fn(move |req| app.clone().oneshot(req));
            let _ = timeout(
                CONNECTION_TIMEOUT,
                hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(hyper_util::rt::TokioIo::new(socket), service),
            )
            .await;
        });
    }
    drop(listener);
    let _ = timeout(
        CONNECTION_TIMEOUT + Duration::from_secs(1),
        slots.acquire_many(max_connections as u32),
    )
    .await;
}

async fn run() -> Result<(), StartupError> {
    let loaded = load_config()?;
    if (!loaded.internal_addr.ip().is_loopback()
        || loaded.worker_addr.is_some_and(|a| !a.ip().is_loopback()))
        && loaded.allow_non_loopback
    {
        eprintln!("pm-verifier-server: warning: binding plaintext HTTP on non-loopback address");
    }

    let shutdown = loaded.cfg.shutdown.clone();
    let shutdown_cfg = loaded.cfg.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        shutdown_cfg.shutting_down.store(true, Ordering::Release);
        shutdown_cfg.shutdown.notify_waiters();
    });

    if let (Some(pat_host), Some(cb_token)) = (
        loaded.cfg.auth.pat_host(),
        loaded.cfg.host_callback_token.as_ref(),
    ) {
        quarantine::spawn_host_quarantine_worker(
            loaded.cfg.clone(),
            pat_host.http().clone(),
            pat_host.host_url().to_owned(),
            cb_token.clone(),
            shutdown.clone(),
        );
    }

    // Reap on startup and periodically even when every worker is offline.
    // Keep the more expensive sidecar sweep on its own schedule.
    let prune_cfg = loaded.cfg.clone();
    let prune_stop = shutdown.clone();
    tokio::spawn(async move {
        let mut reap = tokio::time::interval(Duration::from_secs(prune_cfg.lease_ttl_secs.min(30)));
        let mut prune = tokio::time::interval_at(
            tokio::time::Instant::now() + BACKGROUND_PRUNE_INTERVAL,
            BACKGROUND_PRUNE_INTERVAL,
        );
        reap.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        prune.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = prune_stop.notified() => break,
                _ = reap.tick() => {
                    if let Err(err) = http::recover_stalled_jobs(&prune_cfg).await {
                        eprintln!("pm-verifier-server: queue recovery failed ({})", err.code);
                    }
                }
                _ = prune.tick() => {
                    prune_settled_queue_entries(&prune_cfg).await;
                }
            }
        }
    });

    match loaded.worker_addr {
        Some(worker_addr) => {
            let internal_listener = TcpListener::bind(loaded.internal_addr)
                .await
                .map_err(StartupError::BindFailed)?;
            let worker_listener = TcpListener::bind(worker_addr)
                .await
                .map_err(StartupError::BindFailed)?;
            let internal_router = build_internal_router(loaded.cfg.clone());
            let worker_router = build_worker_router(loaded.cfg);
            let s1 = shutdown.clone();
            let s2 = shutdown.clone();
            tokio::join!(
                serve(
                    internal_listener,
                    internal_router,
                    MAX_INTERNAL_CONNECTIONS,
                    async move {
                        s1.notified().await;
                    }
                ),
                serve(
                    worker_listener,
                    worker_router,
                    loaded.max_worker_connections,
                    async move {
                        s2.notified().await;
                    }
                ),
            );
        }
        None => {
            let listener = TcpListener::bind(loaded.internal_addr)
                .await
                .map_err(StartupError::BindFailed)?;
            let router = build_router(loaded.cfg);
            let s1 = shutdown.clone();
            serve(
                listener,
                router,
                loaded.max_worker_connections,
                async move {
                    s1.notified().await;
                },
            )
            .await;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pm-verifier-server: {err}");
            ExitCode::FAILURE
        }
    }
}
