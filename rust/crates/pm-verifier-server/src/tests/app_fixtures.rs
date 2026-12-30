fn hold_queue_lock(queue: &QueueStore) -> std::fs::File {
    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(queue.lock_path())
        .unwrap();
    fs4::FileExt::try_lock(&file).unwrap();
    file
}

fn static_test_app(dir: &Path, key: &str, kid: Option<&str>) -> App {
    let signer =
        ReceiptSigner::new(dir, key.as_bytes().to_vec(), kid.map(ToOwned::to_owned)).unwrap();
    let auth = Authenticator::new(
        Sha256::digest(HOST_TOKEN).into(),
        Some(StaticWorkerAuth {
            token_sha256: Sha256::digest(WORKER_TOKEN).into(),
            worker_id: "worker-1".into(),
        }),
        None,
    );
    Arc::new(Config {
        queue: QueueStore::in_state_dir(dir),
        payloads: PayloadStore::new(dir),
        runner_payloads: RunnerPayloadStore::new(dir),
        signer,
        auth,
        cap: "lean4:l1".into(),
        environment: "lean436".into(),
        lease_ttl_secs: 120,
        allow_self_verify: false,
        canary_interval: 0,
        retention_secs: DEFAULT_RETENTION_SECS,
        min_query_grace_secs: crate::http::DEFAULT_MIN_QUERY_GRACE_SECS,
        max_queue_wait_secs: crate::DEFAULT_MAX_QUEUE_WAIT_SECS,
        max_retained_jobs: DEFAULT_MAX_RETAINED_JOBS,
        enable_draft_compat: false,
        host_callback_token: None,
        slots: Arc::new(Semaphore::new(8)),
        long_poll_slots: Arc::new(Semaphore::new(1_920)),
        draft_queue: Mutex::new(DraftQueue::default()),
        registry: Mutex::new(WorkerRegistry::default()),
        quarantine: QuarantineStore::load(dir).unwrap(),
        notify_trusted: Notify::new(),
        notify_draft: Notify::new(),
        shutdown: Arc::new(Notify::new()),
        shutting_down: AtomicBool::new(false),
    })
}

fn unified_test_app(
    dir: &Path,
    host_url: String,
    canary_interval: u64,
    allow_self_verify: bool,
) -> App {
    let signer = ReceiptSigner::new(dir, KEY_V1.as_bytes().to_vec(), Some("k1".into())).unwrap();
    let auth = Authenticator::new(
        Sha256::digest(HOST_TOKEN).into(),
        Some(StaticWorkerAuth {
            token_sha256: Sha256::digest(WORKER_TOKEN).into(),
            worker_id: "static-core".into(),
        }),
        Some(PatHostAuth::new(host_url).unwrap()),
    );
    Arc::new(Config {
        queue: QueueStore::in_state_dir(dir),
        payloads: PayloadStore::new(dir),
        runner_payloads: RunnerPayloadStore::new(dir),
        signer,
        auth,
        cap: "lean4:l1".into(),
        environment: "lean436".into(),
        lease_ttl_secs: 120,
        allow_self_verify,
        canary_interval,
        retention_secs: DEFAULT_RETENTION_SECS,
        min_query_grace_secs: crate::http::DEFAULT_MIN_QUERY_GRACE_SECS,
        max_queue_wait_secs: crate::DEFAULT_MAX_QUEUE_WAIT_SECS,
        max_retained_jobs: DEFAULT_MAX_RETAINED_JOBS,
        enable_draft_compat: true,
        host_callback_token: Some(CALLBACK_TOKEN.into()),
        slots: Arc::new(Semaphore::new(8)),
        long_poll_slots: Arc::new(Semaphore::new(1_920)),
        draft_queue: Mutex::new(DraftQueue::default()),
        registry: Mutex::new(WorkerRegistry::default()),
        quarantine: QuarantineStore::load(dir).unwrap(),
        notify_trusted: Notify::new(),
        notify_draft: Notify::new(),
        shutdown: Arc::new(Notify::new()),
        shutting_down: AtomicBool::new(false),
    })
}

fn static_scoped_test_app(dir: &Path, cap: &str, env: &str) -> App {
    let mut cfg = static_test_app(dir, KEY_V1, Some("k1"));
    let inner = Arc::get_mut(&mut cfg).unwrap();
    inner.cap = cap.into();
    inner.environment = env.into();
    cfg
}
