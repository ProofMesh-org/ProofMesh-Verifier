use super::*;
use pm_verifier_contract::queue::{CompleteResult, QueueState, TrustPolicy};

#[test]
fn gateway_502_across_capacity_claim_and_complete_never_leaks_reservation() {
    for stage in ["capacity", "claim", "complete"] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let (done, stop) = mpsc::channel();
        let server = thread::spawn(move || {
            let mut stream = expect_http(&listener, "/v1/capacity");
            if stage == "capacity" {
                write_http_gateway_502(&mut stream);
                return;
            }
            write_http_json(&mut stream, "200 OK", &resource_ack());

            let mut stream = expect_http(&listener, "/v1/resource-claim");
            if stage == "claim" {
                write_http_gateway_502(&mut stream);
                return;
            }
            let request = sample_req("lab725:holdout-check", b"{}");
            let lease = sample_lease(&request, 220);
            write_http_json(
                &mut stream,
                "200 OK",
                &json!({"request": request, "lease": lease}),
            );

            let mut stream = expect_http(&listener, "/v1/start");
            write_http_json(&mut stream, "200 OK", &json!({"status": "started"}));

            let mut attempts = 0;
            serve_until_released(&listener, &stop, |stream| {
                let (path, _, mut stream) = read_http_req(stream);
                assert_eq!(path, "/v1/complete");
                attempts += 1;
                write_http_gateway_502(&mut stream);
            });
            assert!((2..=7).contains(&attempts));
        });
        let client = loopback_test_client(Duration::from_secs(5));
        let renew_client = build_renew_client(&cfg.base).unwrap();
        let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
        let result = tick(&client, &renew_client, &cfg, &shutdown, false);
        if stage == "complete" {
            done.send(()).unwrap();
        }
        assert_eq!(result, Err(ServiceError::HttpStatus(502)), "stage={stage}");
        join_test_http(server);
        assert_eq!(cfg.ledger.used(), (0, 0, 0), "stage={stage}");
    }
}

// Close a fully read POST with TCP RST, not a synthetic reqwest error.
fn reset(stream: std::net::TcpStream) {
    socket2::Socket::from(stream)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
}

fn listen(cfg: &mut ServiceConfig) -> (TcpListener, Client, ShutdownControl) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let client = crate::service::build_http_client(&cfg.base, Duration::from_secs(35)).unwrap();
    (
        listener,
        client,
        ShutdownControl::new(cfg.drain_timeout, false),
    )
}

const OUTAGE: Duration = Duration::from_millis(1800);

#[test]
fn capacity_and_claim_recover_through_gateway_and_resets() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    cfg.poll_interval = Duration::from_secs(30);
    cfg.wait_secs = 20;
    let (listener, client, shutdown) = listen(&mut cfg);
    let quit = shutdown.clone();
    let heartbeat = cfg.heartbeat_file.clone();
    let server = thread::spawn(move || {
        let _guard = StopOnServerPanic(quit.clone());
        let mut first = expect_http(&listener, "/v1/capacity");
        fs::remove_file(&heartbeat).unwrap();
        let start = Instant::now();
        write_http_gateway_502(&mut first);
        drop(first);
        let deadline = start + TEST_HTTP_LIMIT;
        let mut claims = 0;
        loop {
            let (path, _, headers, mut stream) =
                accept_test_request_headers_until(&listener, deadline, "recovery");
            match path.as_str() {
                "/v1/capacity" => write_http_json(&mut stream, "200 OK", &resource_ack()),
                "/v1/resource-claim" => {
                    claims += 1;
                    assert!(claims <= 6);
                    assert!(!headers.contains_key("x-pm-wait-secs"));
                    if start.elapsed() < OUTAGE {
                        reset(stream);
                        continue;
                    }
                    assert!(claims >= 2 && heartbeat.is_file());
                    let request = sample_req("lab725:holdout-check", b"{}");
                    let lease = sample_lease(&request, 220);
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({"request":request,"lease":lease}),
                    );
                    break;
                }
                _ => panic!("unexpected {path}"),
            }
        }
        write_http_json(
            &mut expect_http(&listener, "/v1/start"),
            "200 OK",
            &json!({"status":"started"}),
        );
        let mut stream = expect_http(&listener, "/v1/complete");
        quit.request_drain();
        write_http_json(&mut stream, "200 OK", &json!({"status":"completed"}));
        let elapsed = start.elapsed();
        write_http_json(
            &mut expect_http(&listener, "/v1/capacity"),
            "200 OK",
            &resource_ack(),
        );
        eprintln!("capacity/claim through complete: {elapsed:?} ({claims} claims)");
        assert!(elapsed < TEST_HTTP_LIMIT);
    });
    run_loop(&client, &client, &cfg, &shutdown).unwrap();
    join_test_http(server);
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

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
fn active_lease_and_capacity_keepalive_recover_during_execution() {
    let dir = tempfile::tempdir().unwrap();
    let mut request = sample_req("lab725:holdout-check", b"{}");
    write_sleep_runner_plan(dir.path(), &mut request, 4, None);
    let script = fs::canonicalize(dir.path().join("sleep-runner.sh")).unwrap();
    let mut cfg = test_cfg(
        dir.path().to_owned(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(BTreeSet::from([script])),
    );
    cfg.renew_interval = Some(Duration::from_millis(500));
    let (listener, client, shutdown) = listen(&mut cfg);
    let server = thread::spawn(move || {
        let lease = sample_lease(&request, 220);
        let (_, _, initial, mut capacity) = read_http_req_headers(accept_test_stream_until(
            &listener,
            Instant::now() + TEST_HTTP_LIMIT,
        ));
        let ack = json!({"protocol":1,"resource_decline":true,"ttl_secs":1});
        write_http_json(&mut capacity, "200 OK", &ack);
        write_http_json(
            &mut expect_http(&listener, "/v1/resource-claim"),
            "200 OK",
            &json!({"request":request,"lease":lease}),
        );
        write_http_json(
            &mut expect_http(&listener, "/v1/start"),
            "200 OK",
            &json!({"status":"started"}),
        );
        let mut start = None;
        let mut recovered = BTreeMap::new();
        let mut failed = BTreeMap::new();
        let deadline = Instant::now() + TEST_HTTP_LIMIT;
        loop {
            let (path, body, headers, mut stream) =
                accept_test_request_headers_until(&listener, deadline, "active job");
            let reply = match path.as_str() {
                "/v1/complete" => {
                    assert_eq!(
                        serde_json::from_slice::<Receipt>(&body).unwrap().outcome,
                        Outcome::Passed
                    );
                    write_http_json(&mut stream, "200 OK", &json!({"status":"completed"}));
                    break;
                }
                "/v1/capacity" => {
                    assert_eq!(headers["x-pm-capacity-seq"], initial["x-pm-capacity-seq"]);
                    ack.clone()
                }
                "/v1/renew" => {
                    let ids: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(ids["lease_id"], lease.lease_id);
                    json!(lease)
                }
                _ => panic!("unexpected {path}"),
            };
            let elapsed = start.get_or_insert_with(Instant::now).elapsed();
            if elapsed < OUTAGE {
                *failed.entry(path.clone()).or_insert(0) += 1;
                let status = if path == "/v1/renew" {
                    "503 Unavailable"
                } else {
                    "504 Gateway Timeout"
                };
                write_http_json(&mut stream, status, &json!({}));
            } else {
                write_http_json(&mut stream, "200 OK", &reply);
                recovered.entry(path).or_insert(elapsed);
            }
        }
        for path in ["/v1/capacity", "/v1/renew"] {
            assert!((2..=6).contains(&failed[path]));
            assert!(recovered[path] < TEST_HTTP_LIMIT);
            eprintln!("{path} recovered in {:?}", recovered[path]);
        }
    });
    let result = tick(&client, &client, &cfg, &shutdown, false);
    join_test_http(server);
    assert_eq!(result, Ok(TickOutcome::Processed));
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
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
