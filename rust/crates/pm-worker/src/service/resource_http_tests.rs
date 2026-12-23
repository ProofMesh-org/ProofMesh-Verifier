use super::*;

/// Change the sampled host *after* receiving the HTTP long poll. The first
/// lease must be returned without a receipt, then three spaced samples must
/// precede the next claim. The listener also bounds a broken busy loop.
#[test]
fn pressure_during_long_poll_declines_then_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_owned();
    let mut cfg = test_cfg(root.clone(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    cfg.wait_secs = 20;
    let stop = Arc::new(AtomicBool::new(false));
    let quit = stop.clone();
    let server = thread::spawn(move || {
        struct StopOnExit(Arc<AtomicBool>);
        impl Drop for StopOnExit {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let _guard = StopOnExit(quit.clone());
        let request = sample_req("lab725:holdout-check", b"{}");
        let lease = ExecutionLease {
            lease_id: "lease-0000000000000001".into(),
            request_id: request.request_id.clone(),
            worker_id: "worker-1".into(),
            epoch: 1,
            attempt: 1,
            acquired_at: 100,
            expires_at: 220,
        };
        let mut claims = 0;
        let mut declined = false;
        let mut paused = None;
        let mut slots = None;
        let deadline = Instant::now() + Duration::from_secs(15);
        listener.set_nonblocking(true).unwrap();
        for _ in 0..20 {
            let stream = loop {
                if Instant::now() > deadline {
                    quit.store(true, Ordering::Release);
                    panic!("resource recovery timed out");
                }
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            let (path, bytes, mut stream) = read_http_req(stream);
            let response = match path.as_str() {
                "/v1/capacity" => {
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    slots = body["available_slots"].as_u64();
                    if slots == Some(0) && claims == 1 && paused.is_none() {
                        paused = Some(Instant::now());
                        set_available(&root, 24);
                    }
                    resource_ack()
                }
                "/v1/resource-claim" => {
                    assert_eq!(slots, Some(1));
                    claims += 1;
                    if claims == 1 {
                        set_available(&root, 2);
                        json!({"request":request,"lease":lease})
                    } else {
                        assert!(declined);
                        assert!(paused.unwrap().elapsed() >= Duration::from_secs(2));
                        quit.store(true, Ordering::Release);
                        write_http_json(&mut stream, "200 OK", &json!(null));
                        return;
                    }
                }
                "/v1/decline" => {
                    assert!(!declined);
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(body["lease_id"], lease.lease_id);
                    assert_eq!(body["request_id"], request.request_id);
                    assert_eq!(body["reason"], "temporary");
                    declined = true;
                    json!({"status":"declined"})
                }
                other => panic!("unexpected request before recovery: {other}"),
            };
            write_http_json(&mut stream, "200 OK", &response);
        }
        quit.store(true, Ordering::Release);
        panic!("too many requests during pause");
    });
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    run_loop(&client, &cfg, &stop).unwrap();
    server.join().unwrap();
    assert!(cfg.heartbeat_file.is_file());
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn paused_once_and_failed_writes_never_leak_a_reservation() {
    for stage in ["paused", "idle", "claim", "start", "bad_ack", "complete"] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
        if stage == "paused" {
            set_available(dir.path(), 2);
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let ledger = cfg.ledger.clone();
        let server = thread::spawn(move || {
            let (path, bytes, mut stream) = read_http_req(listener.accept().unwrap().0);
            assert_eq!(path, "/v1/capacity");
            let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(report["available_slots"], u8::from(stage != "paused"));
            write_http_json(&mut stream, "200 OK", &resource_ack());
            if stage == "paused" {
                return;
            }
            let (path, _, mut stream) = read_http_req(listener.accept().unwrap().0);
            assert_eq!(path, "/v1/resource-claim");
            assert_eq!(ledger.used().2, 1);
            if stage == "claim" {
                return;
            }
            if stage == "idle" {
                write_http_json(&mut stream, "200 OK", &json!(null));
                return;
            }
            let request = sample_req("lab725:holdout-check", b"{}");
            let lease = ExecutionLease {
                lease_id: "lease-0000000000000001".into(),
                request_id: request.request_id.clone(),
                worker_id: "worker-1".into(),
                epoch: 1,
                attempt: 1,
                acquired_at: 100,
                expires_at: 220,
            };
            write_http_json(
                &mut stream,
                "200 OK",
                &json!({"request":request,"lease":lease}),
            );
            let (path, _, mut stream) = read_http_req(listener.accept().unwrap().0);
            assert_eq!(path, "/v1/start");
            if stage == "bad_ack" {
                write_http_json(&mut stream, "202 Accepted", &json!({"status":"started"}));
                return;
            }
            if stage == "start" {
                return;
            }
            write_http_json(&mut stream, "200 OK", &json!({"status":"started"}));
            let (path, _, _) = read_http_req(listener.accept().unwrap().0);
            assert_eq!(path, "/v1/complete");
            assert_eq!(ledger.used(), (0, 0, 0));
        });
        let client = Client::builder()
            .timeout(Duration::from_secs(4))
            .build()
            .unwrap();
        let result = tick(&client, &cfg, &Arc::new(AtomicBool::new(false)), false);
        match stage {
            "paused" => assert_eq!(result, Ok(TickOutcome::Paused)),
            "bad_ack" => assert_eq!(result, Err(ServiceError::Decode("lease transition"))),
            "idle" => assert_eq!(result, Ok(TickOutcome::Idle)),
            _ => assert_eq!(result, Err(ServiceError::Transport)),
        }
        server.join().unwrap();
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}
