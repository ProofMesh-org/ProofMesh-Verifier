use super::*;

pub(super) fn check_parent_recovery_and_recycling() {
    let fx = WorkspaceFixture::create("recovery");
    let spawns = Arc::new(AtomicUsize::new(0));
    let terminated = Arc::new(AtomicUsize::new(0));
    let replies = Arc::new(Mutex::new(VecDeque::from([
        // Request 1 on parent #2: child_isolated=false -> anomaly -> kill parent #2!
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::Exited,
            exit_code: Some(0),
            signal: None,
            diagnostic: "'demo' depends on axioms: [propext]\nProofMeshSelfcheckLean:4.36.0\n"
                .into(),
            elapsed_ms: 50,
            peak_rss_kb: Some(60_000),
            child_isolated: false,
        }),
        // Request 2 on rebuilt parent #3: succeeds (request count = 1 of max 2).
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::Exited,
            exit_code: Some(0),
            signal: None,
            diagnostic: "'demo' depends on axioms: [propext]\nProofMeshSelfcheckLean:4.36.0\n"
                .into(),
            elapsed_ms: 50,
            peak_rss_kb: Some(60_000),
            child_isolated: true,
        }),
        // Request 3 on parent #3: succeeds (request count = 2 of max 2).
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::Exited,
            exit_code: Some(0),
            signal: None,
            diagnostic: "'demo' depends on axioms: [propext]\nProofMeshSelfcheckLean:4.36.0\n"
                .into(),
            elapsed_ms: 50,
            peak_rss_kb: Some(60_000),
            child_isolated: true,
        }),
        // Request 4 triggers clean recycle -> spawns parent #4 -> succeeds.
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::Exited,
            exit_code: Some(0),
            signal: None,
            diagnostic: "'demo' depends on axioms: [propext]\nProofMeshSelfcheckLean:4.36.0\n"
                .into(),
            elapsed_ms: 50,
            peak_rss_kb: Some(60_000),
            child_isolated: true,
        }),
    ])));
    let factory = ScriptedFactory {
        banners: Mutex::new(VecDeque::from([
            // Parent #1 violates Gate 1 (parent_threads = 3) -> immediately rejected & terminated.
            Ok(fx.ready_banner(2001, 3)),
            // Parent #2 passes handshake, then returns child_isolated=false.
            Ok(fx.ready_banner(2002, 1)),
            // Parent #3 serves 2 clean requests (hitting max_requests_per_parent=2).
            Ok(fx.ready_banner(2003, 1)),
            // Parent #4 spawned cleanly on recycle.
            Ok(fx.ready_banner(2004, 1)),
        ])),
        replies,
        seen_sources: Arc::new(Mutex::new(Vec::new())),
        spawns: Arc::clone(&spawns),
        terminated: Arc::clone(&terminated),
    };
    let pool = PrewarmPool::with_factory(base_config(false, 2), Box::new(factory)).unwrap();
    let verifier = fx.verifier();
    let allowed = BTreeSet::from(["Mathlib".to_owned()]);
    let stop = AtomicBool::new(false);
    let module = Module {
        source: "import Mathlib\ntheorem demo : 1 + 1 = 2 := by decide\n",
        signatures: &["theorem demo : 1 + 1 = 2"],
        allowed_imports: &allowed,
        target_module: None,
    };

    // Call 1: parent #1 rejected due to parent_threads=3 -> EnvFault (fallback_to_cold=false).
    let r1 = verifier.verify_with_prewarm(&module, &pool, &stop);
    assert_eq!(r1.execution_class, Some(ExecutionClass::EnvFault));
    assert!(r1.diagnostic.contains("single-threaded"));

    // Call 2: parent #2 returns child_isolated=false -> rejected & destroyed!
    let r2 = verifier.verify_with_prewarm(&module, &pool, &stop);
    assert_eq!(r2.execution_class, Some(ExecutionClass::EnvFault));
    assert!(r2.diagnostic.contains("child_isolated"));

    // Calls 3 & 4: parent #3 succeeds twice (pid 2003).
    assert!(verifier.verify_with_prewarm(&module, &pool, &stop).ok);
    assert!(verifier.verify_with_prewarm(&module, &pool, &stop).ok);
    assert_eq!(pool.stats().parent_pid, Some(2003));

    // Call 5: max_requests_per_parent=2 triggers clean recycle to parent #4 (pid 2004).
    assert!(verifier.verify_with_prewarm(&module, &pool, &stop).ok);
    assert_eq!(pool.stats().parent_pid, Some(2004));
    assert_eq!(spawns.load(Ordering::SeqCst), 4);
    assert_eq!(terminated.load(Ordering::SeqCst), 3);
}

pub(super) fn check_timeout_and_cancellation_recycling() {
    let fx = WorkspaceFixture::create("proto-recycle");
    let spawns = Arc::new(AtomicUsize::new(0));
    let terminated = Arc::new(AtomicUsize::new(0));
    let replies = Arc::new(Mutex::new(VecDeque::from([
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::TimedOut,
            exit_code: None,
            signal: Some(9),
            diagnostic: String::new(),
            elapsed_ms: 1000,
            peak_rss_kb: None,
            child_isolated: true,
        }),
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::Cancelled,
            exit_code: None,
            signal: None,
            diagnostic: String::new(),
            elapsed_ms: 50,
            peak_rss_kb: None,
            child_isolated: true,
        }),
        Ok(VerifyResponse {
            request_id: 0,
            status: ResponseStatus::Exited,
            exit_code: Some(0),
            signal: None,
            diagnostic: "'demo' depends on axioms: [propext]\nProofMeshSelfcheckLean:4.36.0\n"
                .into(),
            elapsed_ms: 40,
            peak_rss_kb: Some(71_000),
            child_isolated: true,
        }),
    ])));
    let factory = ScriptedFactory {
        banners: Mutex::new(VecDeque::from([
            Ok(fx.ready_banner(4001, 1)),
            Ok(fx.ready_banner(4002, 1)),
            Ok(fx.ready_banner(4003, 1)),
        ])),
        replies,
        seen_sources: Arc::new(Mutex::new(Vec::new())),
        spawns: Arc::clone(&spawns),
        terminated: Arc::clone(&terminated),
    };
    let pool = PrewarmPool::with_factory(base_config(false, 100), Box::new(factory)).unwrap();
    let verifier = fx.verifier();
    let allowed = BTreeSet::from(["Mathlib".to_owned()]);
    let stop = AtomicBool::new(false);
    let module = Module {
        source: "import Mathlib\ntheorem demo : 1 + 1 = 2 := by decide\n",
        signatures: &["theorem demo : 1 + 1 = 2"],
        allowed_imports: &allowed,
        target_module: None,
    };

    let r1 = verifier.verify_with_prewarm(&module, &pool, &stop);
    assert_eq!(r1.execution_class, Some(ExecutionClass::ResourceLimit));
    assert_eq!(terminated.load(Ordering::SeqCst), 1);
    assert_eq!(pool.stats().parent_pid, None);

    let r2 = verifier.verify_with_prewarm(&module, &pool, &stop);
    assert_eq!(r2.execution_class, Some(ExecutionClass::Transport));
    assert_eq!(terminated.load(Ordering::SeqCst), 2);
    assert_eq!(pool.stats().parent_pid, None);

    let r3 = verifier.verify_with_prewarm(&module, &pool, &stop);
    assert!(r3.ok, "{r3:?}");
    assert_eq!(spawns.load(Ordering::SeqCst), 3);
    assert_eq!(pool.stats().parent_restarts, 2);
    assert_eq!(pool.stats().parent_pid, Some(4003));
    pool.shutdown();
}

pub(super) fn check_queued_caller_limits() {
    struct BlockingSession {
        banner: ReadyBanner,
        started: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
    }
    impl PrewarmSession for BlockingSession {
        fn ready_banner(&self) -> &ReadyBanner {
            &self.banner
        }
        fn execute(
            &mut self,
            req: &VerifyRequest,
            deadline: Instant,
            cancelled: &AtomicBool,
        ) -> Result<VerifyResponse, SessionError> {
            self.started.store(true, Ordering::Release);
            while !self.release.load(Ordering::Acquire) {
                if cancelled.load(Ordering::Acquire) {
                    return Err(SessionError::Cancelled);
                }
                if Instant::now() >= deadline {
                    return Err(SessionError::TimedOut);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(VerifyResponse {
                request_id: req.request_id,
                status: ResponseStatus::Exited,
                exit_code: Some(0),
                signal: None,
                diagnostic: "'demo' depends on axioms: [propext]\nProofMeshSelfcheckLean:4.36.0\n"
                    .into(),
                elapsed_ms: 50,
                peak_rss_kb: Some(70_000),
                child_isolated: true,
            })
        }
        fn terminate(&mut self) {}
    }
    struct BlockingFactory {
        banner: ReadyBanner,
        started: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
    }
    impl SessionFactory for BlockingFactory {
        fn spawn(
            &self,
            _spec: &SpawnSpec<'_>,
            _cancelled: &AtomicBool,
        ) -> Result<Box<dyn PrewarmSession>, SessionError> {
            Ok(Box::new(BlockingSession {
                banner: self.banner.clone(),
                started: Arc::clone(&self.started),
                release: Arc::clone(&self.release),
            }))
        }
    }

    let fx = Arc::new(WorkspaceFixture::create("queue-bounds"));
    let started = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let pool = PrewarmPool::with_factory(
        base_config(false, 100),
        Box::new(BlockingFactory {
            banner: fx.ready_banner(5001, 1),
            started: Arc::clone(&started),
            release: Arc::clone(&release),
        }),
    )
    .unwrap();

    let fx1 = Arc::clone(&fx);
    let pool1 = pool.clone();
    let t1 = std::thread::spawn(move || {
        let v = fx1.verifier();
        let allowed = BTreeSet::from(["Mathlib".to_owned()]);
        let stop = AtomicBool::new(false);
        let module = Module {
            source: "import Mathlib\ntheorem demo : 1 + 1 = 2 := by decide\n",
            signatures: &["theorem demo : 1 + 1 = 2"],
            allowed_imports: &allowed,
            target_module: None,
        };
        v.verify_with_prewarm(&module, &pool1, &stop)
    });

    while !started.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(5));
    }

    // Queued caller #2 with short deadline returns ResourceLimit promptly while #1 holds the slot.
    let mut v2 = fx.verifier();
    v2.limits.timeout = Duration::from_millis(80);
    let allowed = BTreeSet::from(["Mathlib".to_owned()]);
    let stop2 = AtomicBool::new(false);
    let module = Module {
        source: "import Mathlib\ntheorem demo : 1 + 1 = 2 := by decide\n",
        signatures: &["theorem demo : 1 + 1 = 2"],
        allowed_imports: &allowed,
        target_module: None,
    };
    let t_start = Instant::now();
    let res2 = v2.verify_with_prewarm(&module, &pool, &stop2);
    assert_eq!(res2.execution_class, Some(ExecutionClass::ResourceLimit));
    assert!(
        t_start.elapsed() < Duration::from_secs(2),
        "queued timeout took too long: {:?}",
        t_start.elapsed()
    );

    // Queued caller #3 cancelled mid-wait returns Transport promptly.
    let stop3 = Arc::new(AtomicBool::new(false));
    let stop3_flip = Arc::clone(&stop3);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(40));
        stop3_flip.store(true, Ordering::Release);
    });
    let res3 = fx.verifier().verify_with_prewarm(&module, &pool, &stop3);
    assert_eq!(res3.execution_class, Some(ExecutionClass::Transport));

    // Release caller #1 -> completes cleanly.
    release.store(true, Ordering::Release);
    assert!(t1.join().unwrap().ok);
    pool.shutdown();
}
