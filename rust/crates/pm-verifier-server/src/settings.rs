use crate::{http::DEFAULT_MIN_QUERY_GRACE_SECS, StartupError, MAX_INTERNAL_CONNECTIONS};
use pm_verifier_contract::protocol::is_valid_identifier;
use std::{env, net::SocketAddr};
use subtle::ConstantTimeEq;

const DEFAULT_LEASE_TTL_SECS: u64 = 120;
const MIN_LEASE_TTL_SECS: u64 = 5;
const MAX_LEASE_TTL_SECS: u64 = 3_600;
const DEFAULT_MAX_WORKER_CONNECTIONS: usize = 2_560; // 2048 workers + 512 control-plane reserve
const MIN_WORKER_CONNECTIONS: usize = 128;
const MAX_WORKER_CONNECTIONS_LIMIT: usize = 8_192;

pub(super) fn read_secret(name: &'static str) -> Result<String, StartupError> {
    env::var(name)
        .ok()
        .filter(|s| {
            s.len() >= 32 && s.bytes().all(|b| b.is_ascii_graphic()) && !s.starts_with("pmt_")
        })
        .ok_or(StartupError::MissingOrInvalidSecret(name))
}

pub(super) fn read_optional_secret(name: &'static str) -> Result<Option<String>, StartupError> {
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

pub(super) fn read_identifier(name: &'static str) -> Result<String, StartupError> {
    env::var(name)
        .ok()
        .filter(|s| is_valid_identifier(s))
        .ok_or(StartupError::InvalidIdentifier(name))
}

pub(super) fn read_optional_identifier(name: &'static str) -> Result<Option<String>, StartupError> {
    match env::var(name) {
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(StartupError::InvalidIdentifier(name)),
        Ok(val) if val.trim().is_empty() => Ok(None),
        Ok(val) if is_valid_identifier(&val) => Ok(Some(val)),
        Ok(_) => Err(StartupError::InvalidIdentifier(name)),
    }
}

pub(super) fn read_optional_trimmed(name: &'static str) -> Result<Option<String>, StartupError> {
    match env::var(name) {
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(StartupError::InvalidConfig(name)),
        Ok(val) => {
            let trimmed = val.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
    }
}

pub(super) fn parse_bool_flag(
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

pub(super) fn validate_bind_addr(
    addr: SocketAddr,
    allow_non_loopback: bool,
) -> Result<(), StartupError> {
    if !addr.ip().is_loopback() && !allow_non_loopback {
        return Err(StartupError::NonLoopbackRefused(addr));
    }
    Ok(())
}

pub(super) fn validate_loopback_host_url(raw: &str) -> Result<String, StartupError> {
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

pub(super) fn parse_lease_ttl(raw: Option<&str>) -> Result<u64, StartupError> {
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

pub(super) fn parse_u64_env(
    name: &'static str,
    default: u64,
    max: u64,
) -> Result<u64, StartupError> {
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

pub(super) fn parse_min_query_grace(
    raw: Option<&str>,
    retention_secs: u64,
) -> Result<u64, StartupError> {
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
pub(super) fn resolve_quarantine_token(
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

pub(super) fn parse_max_worker_connections(raw: Option<&str>) -> Result<usize, StartupError> {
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

pub(super) fn compute_max_long_polls(max_worker_connections: usize) -> usize {
    max_worker_connections
        .saturating_sub((max_worker_connections / 4).max(32))
        .clamp(1, crate::registry::MAX_WORKERS)
}
