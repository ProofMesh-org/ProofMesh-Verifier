use crate::{
    auth::{Authenticator, PatHostAuth, StaticWorkerAuth},
    draft_queue::DraftQueue,
    http::{App, Config, DEFAULT_MAX_RETAINED_JOBS, DEFAULT_RETENTION_SECS},
    payload::{PayloadStore, RunnerPayloadStore},
    quarantine::QuarantineStore,
    registry::WorkerRegistry,
    scheduler,
    settings::{
        compute_max_long_polls, parse_bool_flag, parse_lease_ttl, parse_max_worker_connections,
        parse_min_query_grace, parse_u64_env, read_identifier, read_optional_identifier,
        read_optional_secret, read_optional_trimmed, read_secret, resolve_quarantine_token,
        validate_bind_addr, validate_loopback_host_url,
    },
    signing::ReceiptSigner,
    StartupError, DEFAULT_CANARY_INTERVAL, DEFAULT_MAX_QUEUE_WAIT_SECS,
};
use pm_verifier_contract::{
    lean::LeanLane,
    queue::{JobState, QueueStore},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env,
    net::SocketAddr,
    path::{Component, PathBuf},
    sync::{atomic::AtomicBool, Arc, Mutex},
};
use tokio::sync::{Notify, Semaphore};

const DEFAULT_BIND: &str = "127.0.0.1:8791";
const MAX_BLOCKING_SLOTS: usize = 16;

pub(super) struct LoadedServer {
    pub(super) cfg: App,
    pub(super) internal_addr: SocketAddr,
    pub(super) worker_addr: Option<SocketAddr>,
    pub(super) allow_non_loopback: bool,
    pub(super) max_worker_connections: usize,
}

pub(super) fn load_config() -> Result<LoadedServer, StartupError> {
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
    restore_queue_metadata(&queue, &payloads, &runner_payloads, &signer, &mut registry)?;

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

pub(super) fn restore_queue_metadata(
    queue: &QueueStore,
    payloads: &PayloadStore,
    runner_payloads: &RunnerPayloadStore,
    signer: &ReceiptSigner,
    registry: &mut WorkerRegistry,
) -> Result<(), StartupError> {
    queue
        .transact_maybe(|q| {
            let mut changed = false;
            let mut live_payloads = BTreeSet::new();
            for job in q.jobs.values_mut() {
                if matches!(job.state, JobState::Queued | JobState::Leased) {
                    live_payloads.insert(job.request.request_id.clone());
                    if let Some(payload) = payloads.load_for_job(job)? {
                        let id = &job.request.request_id;
                        registry.record_submitter(id, payload.submitter_member_id.as_deref());
                        registry
                            .job_hints
                            .insert(id.clone(), scheduler::JobHints::from_sidecar(&payload));
                    }
                    if let Some((_, limits)) = runner_payloads.load_validated(&job.request)? {
                        changed |= job.bind_runner_limits(&limits)?;
                    }
                }
            }
            let live_receipts: BTreeSet<String> = q.receipts.keys().cloned().collect();
            payloads.gc_orphans(&live_payloads);
            runner_payloads.gc_orphans(&live_payloads);
            signer.gc_orphans(&live_receipts);
            Ok(((), changed))
        })
        .map_err(|_| StartupError::InvalidConfig("failed to restore queue metadata"))
}
