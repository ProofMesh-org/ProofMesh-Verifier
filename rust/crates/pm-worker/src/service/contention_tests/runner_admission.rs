#[test]
fn simultaneous_unknown_two_cpu_plans_can_upgrade_while_both_payloads_are_pending() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cfg = two_slot_runner(dir.path(), &listener);
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let run = || tick(&client, &client, &cfg, &shutdown, true);
    let mut queue = QueueState::default();
    thread::scope(|scope| {
        let first = scope.spawn(run);
        let a = poll(&listener);
        let second = scope.spawn(run);
        let b = poll(&listener);
        let mut grant =
            |poll, id| pending_payload(&listener, poll, &mut queue, 100, id, 2.0, "same-config");
        let a = grant(a, "runner-first");
        let b = grant(b, "runner-second");
        // Both slots have leases and hold 1000m. Neither has a plan yet.
        assert_eq!(cfg.ledger.used(), (2000, 512 << 20, 2));
        for ((lease, mut stream, payload), worker) in [(a, first), (b, second)] {
            write_http_json(&mut stream, "200 OK", &payload);
            expect_pass(&listener, &lease);
            assert_eq!(worker.join().unwrap(), Ok(TickOutcome::Processed));
        }
    });
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn upgraded_runner_reassesses_a_legacy_permanent_exclusion_once() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut cfg = two_slot_runner(dir.path(), &listener);
    cfg.config_id = service_config_id(
        &cfg.worker_id,
        cfg.capability.as_deref(),
        cfg.environment.as_deref(),
        &cfg.local_lean,
        &cfg.local_runner,
        cfg.runner_max_mem_bytes,
    );
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    thread::scope(|scope| {
        let worker = scope.spawn(|| tick(&client, &client, &cfg, &shutdown, true));
        let (ready, report) = poll_with_report(&listener);
        let budget = cfg.ledger.budget();
        let legacy = hex::encode(Sha256::digest(format!(
            "{}:{}:{}:{}",
            cfg.config_id, budget.cpu_millis, budget.memory_bytes, budget.slots
        )));
        let config = report["config_id"].as_str().unwrap();
        assert_ne!(legacy, config);
        let mut queue = QueueState::default();
        let id = "runner-first";
        let job = sample_runner_job_json(id, 16_384, 2.0, 10, 16_384);
        queue
            .enqueue(Request {
                request_id: id.into(),
                ..sample_req("lab725:holdout-check", job.as_bytes())
            })
            .unwrap();
        let old = queue.claim("worker-1", &[], 100, 120).unwrap().unwrap();
        queue.enable_resources(&old, &legacy).unwrap();
        queue
            .decline_resources(id, &old.lease_id, "worker-1", 101, true)
            .unwrap();
        assert!(!queue.jobs[id].resource_eligible("worker-1", Some(&legacy), 102));
        let (lease, mut stream, payload) =
            pending_payload(&listener, ready, &mut queue, 102, id, 2.0, config);
        // A genuine permanent decline on the new policy still sticks past backoff.
        let mut incompatible = queue.clone();
        incompatible
            .decline_resources(id, &lease.lease_id, "worker-1", 103, true)
            .unwrap();
        assert!(!incompatible.jobs[id].resource_eligible("worker-1", Some(config), 200));
        write_http_json(&mut stream, "200 OK", &payload);
        expect_pass(&listener, &lease);
        assert_eq!(worker.join().unwrap(), Ok(TickOutcome::Processed));
        assert_eq!(
            crate::service::capacity_payload(&cfg, 2, "ready")["config_id"],
            config
        );
    });
}

#[test]
fn full_cpu_job_runs_on_first_attempt_with_an_idle_long_poll() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let cfg = two_slot_runner(dir.path(), &listener);
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    let run = || tick(&client, &client, &cfg, &shutdown, true);
    thread::scope(|scope| {
        let peer = scope.spawn(run);
        let mut idle = poll(&listener);
        let worker = scope.spawn(run);
        let ready = poll(&listener);
        assert_eq!(cfg.ledger.used(), (2000, 512 << 20, 2));
        let lease = assign(
            &listener,
            ready,
            &mut QueueState::default(),
            100,
            "runner-first",
            2.0,
        );
        expect_pass(&listener, &lease);
        assert_eq!(worker.join().unwrap(), Ok(TickOutcome::Processed));
        assert_eq!(cfg.ledger.used().2, 1);
        write_http_json(&mut idle, "200 OK", &json!(null));
        assert_eq!(peer.join().unwrap(), Ok(TickOutcome::Idle));
    });
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn file_backed_runner_uses_only_the_admission_snapshot() {
    for initially_present in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cfg = two_slot_runner(root, &listener);
        cfg.plans = Some(root.into());
        let program = cfg.local_runner.take().unwrap().program;
        let job = sample_runner_job_json("runner-first", 2048, 2.0, 10, 16_384);
        let request = Request {
            request_id: "runner-first".into(),
            ..sample_req("lab725:holdout-check", job.as_bytes())
        };
        let input = root.join("input.json");
        if initially_present {
            fs::write(&input, &job).unwrap();
        }
        let key = hex::encode(Sha256::digest(request.request_id.as_bytes()));
        fs::write(
            root.join(format!("{key}.json")),
            json!({"request": request, "program": program, "input_file": input}).to_string(),
        )
        .unwrap();
        let client = loopback_test_client(Duration::from_secs(5));
        let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
        thread::scope(|scope| {
            let worker = scope.spawn(|| tick(&client, &client, &cfg, &shutdown, true));
            serve_lease(&listener, &request, &sample_lease(&request, 220));
            // Admission has committed, but the worker cannot dispatch until we ack start.
            let mut start = expect_http(&listener, "/v1/start");
            let expected = if initially_present {
                assert_eq!(cfg.ledger.used(), (2000, 2304 << 20, 1));
                fs::remove_file(&input).unwrap();
                (Outcome::Passed, None)
            } else {
                assert_eq!(cfg.ledger.used(), (1000, 256 << 20, 1));
                fs::write(&input, &job).unwrap();
                (Outcome::InfraFault, Some(FailureClass::Environment))
            };
            write_http_json(&mut start, "200 OK", &json!({"status":"started"}));
            let (path, bytes, mut stream) = next_work_request(&listener);
            assert_eq!(path, "/v1/complete");
            let receipt: Receipt = serde_json::from_slice(&bytes).unwrap();
            write_http_json(
                &mut stream,
                "200 OK",
                &json!({"status":"completed","receipt":receipt}),
            );
            assert_eq!(worker.join().unwrap(), Ok(TickOutcome::Processed));
            assert_eq!(root.join("runner.running").exists(), initially_present);
            assert_eq!((receipt.outcome, receipt.failure_class), expected);
            assert_eq!(cfg.ledger.used(), (0, 0, 0));
        });
    }
}
