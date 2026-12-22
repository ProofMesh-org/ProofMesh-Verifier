//! Standalone authenticated v1 verifier queue server.
//!
//! The Host cannot acquire leases or publish verdicts; workers cannot enqueue
//! jobs or inspect arbitrary status. Plaintext binding to non-loopback
//! addresses is refused unless `PM_VERIFY_ALLOW_NON_LOOPBACK=1` is set.
mod http;
mod payload;
mod signing;

use crate::{
    http::{build_router, App, Config},
    payload::PayloadStore,
    signing::ReceiptSigner,
};
use axum::Router;
use pm_verifier_contract::{protocol::is_valid_identifier, queue::QueueStore};
use sha2::{Digest, Sha256};
use std::{
    env, fmt,
    future::Future,
    net::SocketAddr,
    path::{Component, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
use tower::ServiceExt;

const DEFAULT_BIND: &str = "127.0.0.1:8791";
const DEFAULT_LEASE_TTL_SECS: u64 = 120;
const MIN_LEASE_TTL_SECS: u64 = 5;
const MAX_LEASE_TTL_SECS: u64 = 3_600;
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
const MAX_BLOCKING_SLOTS: usize = 8;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(15);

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
                write!(f, "missing or invalid secret {name} (require >=32 ASCII graphic bytes)")
            }
            Self::DuplicateCredentials => {
                write!(f, "submit token, worker token, and receipt key must be distinct")
            }
            Self::InvalidStateDir => {
                write!(f, "PM_VERIFY_STATE must be an existing absolute directory without '..'")
            }
            Self::InvalidIdentifier(name) => write!(f, "missing or invalid identifier {name}"),
            Self::InvalidConfig(msg) => write!(f, "invalid configuration: {msg}"),
            Self::InvalidBindAddr => write!(f, "invalid PM_VERIFY_BIND socket address"),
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
        .filter(|s| s.len() >= 32 && s.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or(StartupError::MissingOrInvalidSecret(name))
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
        Ok(val) if is_valid_identifier(&val) => Ok(Some(val)),
        Ok(_) => Err(StartupError::InvalidIdentifier(name)),
    }
}

fn parse_allow_non_loopback(raw: Option<&str>) -> Result<bool, StartupError> {
    match raw {
        None | Some("") | Some("0") => Ok(false),
        Some("1") => Ok(true),
        Some(_) => Err(StartupError::InvalidConfig(
            "PM_VERIFY_ALLOW_NON_LOOPBACK must be '0' or '1'",
        )),
    }
}

fn validate_bind_addr(addr: SocketAddr, allow_non_loopback: bool) -> Result<(), StartupError> {
    if !addr.ip().is_loopback() && !allow_non_loopback {
        return Err(StartupError::NonLoopbackRefused(addr));
    }
    Ok(())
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

fn load_config() -> Result<(App, SocketAddr, bool), StartupError> {
    let host = read_secret("PM_VERIFY_SUBMIT_TOKEN")?;
    let worker = read_secret("PM_VERIFY_WORKER_TOKEN")?;
    let key = read_secret("PM_VERIFY_RECEIPT_KEY")?;
    if host == worker || host == key || worker == key {
        return Err(StartupError::DuplicateCredentials);
    }

    let dir = PathBuf::from(env::var_os("PM_VERIFY_STATE").ok_or(StartupError::InvalidStateDir)?);
    if !dir.is_absolute()
        || dir.components().any(|c| matches!(c, Component::ParentDir))
        || !dir.is_dir()
    {
        return Err(StartupError::InvalidStateDir);
    }

    let worker_id = read_identifier("PM_VERIFY_WORKER_ID")?;
    let cap = read_identifier("PM_VERIFY_CAPABILITY")?;
    let environment = read_identifier("PM_VERIFY_ENVIRONMENT")?;
    if cap.starts_with("lean4:")
        && pm_verifier_contract::lean::LeanLane::from_scope(&cap, &environment).is_none()
    {
        return Err(StartupError::InvalidConfig(
            "unsupported Lean capability or unsigned build tier",
        ));
    }
    let kid = read_optional_identifier("PM_VERIFY_RECEIPT_KEY_ID")?;
    let lease_ttl_secs = match env::var("PM_VERIFY_LEASE_TTL_SECS") {
        Err(env::VarError::NotPresent) => DEFAULT_LEASE_TTL_SECS,
        Err(env::VarError::NotUnicode(_)) => {
            return Err(StartupError::InvalidConfig(
                "PM_VERIFY_LEASE_TTL_SECS must be valid UTF-8",
            ));
        }
        Ok(val) => parse_lease_ttl(Some(&val))?,
    };

    let bind_raw = match env::var("PM_VERIFY_BIND") {
        Err(env::VarError::NotPresent) => DEFAULT_BIND.to_owned(),
        Err(env::VarError::NotUnicode(_)) => return Err(StartupError::InvalidBindAddr),
        Ok(val) => val,
    };
    let addr: SocketAddr = bind_raw
        .parse()
        .map_err(|_| StartupError::InvalidBindAddr)?;
    let allow_non_loopback = match env::var("PM_VERIFY_ALLOW_NON_LOOPBACK") {
        Err(env::VarError::NotPresent) => false,
        Err(env::VarError::NotUnicode(_)) => {
            return Err(StartupError::InvalidConfig(
                "PM_VERIFY_ALLOW_NON_LOOPBACK must be '0' or '1'",
            ));
        }
        Ok(val) => parse_allow_non_loopback(Some(&val))?,
    };
    validate_bind_addr(addr, allow_non_loopback)?;

    let signer =
        ReceiptSigner::new(&dir, key.into_bytes(), kid).map_err(StartupError::InvalidConfig)?;

    let cfg = Arc::new(Config {
        queue: QueueStore::in_state_dir(&dir),
        payloads: PayloadStore::new(&dir),
        signer,
        host: Sha256::digest(host).into(),
        worker: Sha256::digest(worker).into(),
        worker_id,
        cap,
        environment,
        lease_ttl_secs,
        slots: Arc::new(Semaphore::new(MAX_BLOCKING_SLOTS)),
        worker_last_seen: std::sync::atomic::AtomicU64::new(0),
        jobs_completed: std::sync::atomic::AtomicU64::new(0),
        jobs_failed: std::sync::atomic::AtomicU64::new(0),
    });
    Ok((cfg, addr, allow_non_loopback))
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

async fn serve(listener: TcpListener, router: Router, shutdown: impl Future<Output = ()>) {
    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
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
        slots.acquire_many(MAX_CONCURRENT_CONNECTIONS as u32),
    )
    .await;
}

async fn run() -> Result<(), StartupError> {
    let (cfg, addr, allow_non_loopback) = load_config()?;
    if !addr.ip().is_loopback() && allow_non_loopback {
        eprintln!(
            "pm-verifier-server: warning: binding plaintext HTTP on non-loopback address {addr}"
        );
    }
    let listener = TcpListener::bind(addr)
        .await
        .map_err(StartupError::BindFailed)?;
    let router = build_router(cfg);
    serve(listener, router, shutdown_signal()).await;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn bind_guard_allows_loopback_and_rejects_non_loopback_unless_opted_in() {
        for loopback in ["127.0.0.1:8791", "127.0.0.2:8080", "[::1]:8791"] {
            let addr: SocketAddr = loopback.parse().unwrap();
            assert!(validate_bind_addr(addr, false).is_ok(), "{loopback}");
        }
        for exposed in [
            "0.0.0.0:8791",
            "[::]:8791",
            "10.0.0.5:8791",
            "192.168.1.2:80",
        ] {
            let addr: SocketAddr = exposed.parse().unwrap();
            assert!(
                matches!(
                    validate_bind_addr(addr, false),
                    Err(StartupError::NonLoopbackRefused(_))
                ),
                "{exposed}"
            );
            assert!(validate_bind_addr(addr, true).is_ok(), "{exposed}");
        }
    }

    #[test]
    fn allow_non_loopback_flag_rejects_unexpected_values() {
        assert!(!parse_allow_non_loopback(None).unwrap());
        assert!(!parse_allow_non_loopback(Some("")).unwrap());
        assert!(!parse_allow_non_loopback(Some("0")).unwrap());
        assert!(parse_allow_non_loopback(Some("1")).unwrap());
        for bad in ["true", "yes", "2", "1 "] {
            assert!(parse_allow_non_loopback(Some(bad)).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn serve_handles_healthz_and_exits_cleanly_on_shutdown_signal() {
        let td = tempfile::tempdir().unwrap();
        let signer = ReceiptSigner::new(
            td.path(),
            b"receipt-key-0123456789abcdef01234567".to_vec(),
            None,
        )
        .unwrap();
        let cfg = Arc::new(Config {
            queue: QueueStore::in_state_dir(td.path()),
            payloads: PayloadStore::new(td.path()),
            signer,
            host: Sha256::digest("host-token-0123456789abcdef0123456789").into(),
            worker: Sha256::digest("worker-token-0123456789abcdef01234567").into(),
            worker_id: "worker-1".into(),
            cap: "lean4:l1".into(),
            environment: "lean436".into(),
            lease_ttl_secs: 120,
            slots: Arc::new(Semaphore::new(8)),
            worker_last_seen: std::sync::atomic::AtomicU64::new(0),
            jobs_completed: std::sync::atomic::AtomicU64::new(0),
            jobs_failed: std::sync::atomic::AtomicU64::new(0),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(listener, build_router(cfg), async move {
            let _ = rx.await;
        }));

        let reply = tokio::task::spawn_blocking(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut text = String::new();
            stream.read_to_string(&mut text).unwrap();
            text
        })
        .await
        .unwrap();

        assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
        assert!(reply.ends_with("{\"ok\":true}"), "{reply}");

        let _ = tx.send(());
        timeout(Duration::from_secs(5), server)
            .await
            .expect("server exited promptly")
            .unwrap();
    }
}
