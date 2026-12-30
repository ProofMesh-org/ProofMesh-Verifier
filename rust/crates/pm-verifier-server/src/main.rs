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
mod config;
mod draft_queue;
mod http;
mod listener;
mod payload;
mod quarantine;
mod registry;
mod scheduler;
mod settings;
mod signing;
mod telemetry;
#[cfg(test)]
mod tests;

use config::load_config;
use http::{build_internal_router, build_router, build_worker_router, prune_settled_queue_entries};
pub(crate) use listener::serve;
use listener::shutdown_signal;
#[cfg(test)]
use settings::{
    compute_max_long_polls, parse_bool_flag, parse_max_worker_connections, parse_min_query_grace,
    resolve_quarantine_token, validate_bind_addr,
};
use std::{fmt, net::SocketAddr, process::ExitCode, sync::atomic::Ordering, time::Duration};
use tokio::net::TcpListener;

const DEFAULT_CANARY_INTERVAL: u64 = 10;
const MAX_INTERNAL_CONNECTIONS: usize = 256;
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
