#[derive(Clone, Copy, Debug)]
enum DropPoint {
    BeforeCommit,
    AfterCommit,
    AfterCommitConflict,
}

fn check_completion_replay(point: DropPoint) {
    let dir = tempfile::tempdir().unwrap();
    let mut request = sample_req("lab725:holdout-check", b"{}");
    write_sleep_runner_plan(dir.path(), &mut request, 0, None);
    let script = fs::canonicalize(dir.path().join("sleep-runner.sh")).unwrap();
    let marker = dir.path().join("runs");
    let body = fs::read_to_string(&script).unwrap().replace(
        "/bin/sleep 0",
        &format!("echo run >> '{}'", marker.display()),
    );
    fs::write(&script, body).unwrap();
    let mut cfg = test_cfg(
        dir.path().to_owned(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(BTreeSet::from([script])),
    );
    let (listener, client, shutdown) = listen(&mut cfg);
    let ledger = cfg.ledger.clone();
    let server = thread::spawn(move || {
        let mut queue = QueueState::default();
        queue.enqueue(request.clone()).unwrap();
        let lease = queue.claim("worker-1", &[], 100, 120).unwrap().unwrap();
        queue.enable_resources(&lease, "test-config").unwrap();
        serve_started_lease(&listener, &request, &lease);
        queue
            .start_execution(&request.request_id, &lease.lease_id, "worker-1", 101)
            .unwrap();
        let policy = TrustPolicy::with_trusted_executor("worker-1").unwrap();
        let mut original = None;
        let mut attempts = 0;
        let mut commits = 0;
        let start = Instant::now();
        loop {
            let (path, body, headers, mut stream) = accept_test_request_headers_until(
                &listener,
                start + TEST_HTTP_LIMIT,
                "completion replay",
            );
            assert_eq!(path, "/v1/complete");
            assert_eq!(ledger.used(), (0, 0, 0));
            attempts += 1;
            assert!(attempts <= 7);
            let mut receipt: Receipt = serde_json::from_slice(&body).unwrap();
            assert_eq!(receipt.request_id, request.request_id);
            assert_eq!(receipt.lease_id, lease.lease_id);
            assert_eq!(receipt.outcome, Outcome::Passed);
            receipt.elapsed_ms = Some(headers["x-pm-elapsed-ms"].parse().unwrap());
            receipt.peak_rss_kb = headers.get("x-pm-peak-rss-kb").map(|s| s.parse().unwrap());
            let wire = (body, headers);
            assert_eq!(&wire, original.get_or_insert_with(|| wire.clone()));
            if matches!(point, DropPoint::BeforeCommit) && start.elapsed() < OUTAGE {
                if attempts == 1 {
                    reset(stream);
                } else {
                    write_http_gateway_502(&mut stream);
                }
                continue;
            }
            if attempts == 2 && matches!(point, DropPoint::AfterCommitConflict) {
                write_http_json(&mut stream, "409 Conflict", &json!({"error":"stale_lease"}));
                break;
            }
            let result = queue.complete(receipt, &policy, 102).unwrap();
            match result {
                CompleteResult::Completed { .. } => commits += 1,
                CompleteResult::Replayed { .. } => assert!(matches!(point, DropPoint::AfterCommit)),
                _ => panic!("unexpected requeue"),
            }
            if attempts == 1 {
                // The queue has committed. Drop the response before any headers (EOF).
                drop(stream);
                continue;
            }
            write_http_json(&mut stream, "200 OK", &json!(result));
            break;
        }
        assert_eq!(commits, 1);
        assert!(attempts >= 2);
        let status = queue.status(&request.request_id).unwrap();
        assert_eq!(status.attempts, 1);
        assert_eq!(status.attempt_history.len(), 1);
        assert!(status.active_lease.is_none());
        assert_eq!(status.receipt.unwrap().outcome, Outcome::Passed);
        start
    });
    let result = tick(&client, &client, &cfg, &shutdown, false);
    let elapsed = join_test_http(server).elapsed();
    eprintln!("{point:?} completion recovery: {elapsed:?}");
    assert!(elapsed < TEST_HTTP_LIMIT);
    if matches!(point, DropPoint::AfterCommitConflict) {
        assert_eq!(result, Err(ServiceError::LeaseLost));
    } else {
        assert_eq!(result, Ok(TickOutcome::Processed));
    }
    assert_eq!(fs::read_to_string(marker).unwrap(), "run\n");
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn resets_before_commit_replay_once_after_switch() {
    check_completion_replay(DropPoint::BeforeCommit);
}

#[test]
fn lost_response_after_commit_returns_replayed_without_double_settlement() {
    check_completion_replay(DropPoint::AfterCommit);
}

#[test]
fn conflict_after_lost_response_stops_replaying() {
    check_completion_replay(DropPoint::AfterCommitConflict);
}

#[test]
fn completion_rejects_client_errors_and_propagates_throttle_without_replay() {
    for code in [400, 401, 403, 404, 409, 422, 429] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
        let (listener, client, shutdown) = listen(&mut cfg);
        let server = thread::spawn(move || {
            let request = sample_req("lab725:holdout-check", b"{}");
            serve_started_lease(&listener, &request, &sample_lease(&request, 220));
            let mut stream = expect_http(&listener, "/v1/complete");
            write!(stream,"HTTP/1.1 {code} Rejected\r\nRetry-After: 90\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        let result = tick(&client, &client, &cfg, &shutdown, false);
        join_test_http(server);
        let expected = match code {
            401 | 403 => ServiceError::Unauthorized,
            409 => ServiceError::LeaseLost,
            429 => ServiceError::RetryAfter(429, Duration::from_secs(90)),
            _ => ServiceError::HttpStatus(code),
        };
        assert_eq!(result, Err(expected));
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}

#[test]
fn shutdown_interrupts_fast_replay_and_retry_after_without_another_post() {
    for throttled in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
        let (listener, client, shutdown) = listen(&mut cfg);
        let quit = shutdown.clone();
        let server = thread::spawn(move || {
            let _guard = StopOnServerPanic(quit.clone());
            if throttled {
                let mut stream = expect_http(&listener, "/v1/capacity");
                stream.write_all(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 90\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                thread::sleep(Duration::from_millis(500));
            } else {
                let request = sample_req("lab725:holdout-check", b"{}");
                serve_started_lease(&listener, &request, &sample_lease(&request, 220));
                for _ in 0..3 {
                    write_http_gateway_502(&mut expect_http(&listener, "/v1/complete"));
                }
                // Third backoff has a 600ms floor.
                thread::sleep(Duration::from_millis(75));
            }
            let at = Instant::now();
            quit.request_force_stop();
            (at, listener)
        });
        run_loop(&client, &client, &cfg, &shutdown).unwrap();
        let (at, listener) = join_test_http(server);
        assert!(at.elapsed() < Duration::from_millis(350));
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}

#[test]
fn stalled_completion_replay_gets_only_remaining_window() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let (listener, client, shutdown) = listen(&mut cfg);
    let (release, released) = mpsc::channel();
    let server = thread::spawn(move || {
        let request = sample_req("lab725:holdout-check", b"{}");
        serve_started_lease(&listener, &request, &sample_lease(&request, 220));
        let mut first = expect_http(&listener, "/v1/complete");
        let start = Instant::now();
        write_http_gateway_502(&mut first);
        let mut second = expect_http(&listener, "/v1/complete");
        thread::sleep(Duration::from_millis(500));
        write_http_gateway_502(&mut second);
        let stalled = expect_http(&listener, "/v1/complete");
        released.recv_timeout(Duration::from_secs(6)).unwrap();
        drop(stalled);
        start.elapsed()
    });
    let result = tick(&client, &client, &cfg, &shutdown, false);
    release.send(()).unwrap();
    let elapsed = join_test_http(server);
    eprintln!("stalled replay returned after {elapsed:?}");
    assert!((Duration::from_secs(4)..TEST_HTTP_LIMIT).contains(&elapsed));
    assert_eq!(result, Err(ServiceError::Transport));
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}
