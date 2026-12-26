use super::*;
use crate::service::http_errors::{
    clamp_probe_cooldown_secs, parse_error_body, sanitize_preview, sleep_probe_cooldown,
};

#[test]
fn parse_error_body_extracts_code_cooldown_and_sanitizes_control_chars() {
    let parsed = parse_error_body(
        br#"{"error":"probe_failed","cooldown_secs":300,"detail":"bad\n\r\tline"}"#,
    );
    assert_eq!(parsed.error_code.as_deref(), Some("probe_failed"));
    assert_eq!(parsed.cooldown_secs, Some(300));
    assert!(!parsed.preview.contains('\n'));
    assert!(!parsed.preview.contains('\r'));

    let plain = parse_error_body(b"502 Bad Gateway\r\n<html>upstream</html>");
    assert_eq!(plain.error_code, None);
    assert_eq!(plain.cooldown_secs, None);
    assert_eq!(plain.preview, "502 Bad Gateway <html>upstream</html>");

    let long = "x".repeat(500);
    let clipped = sanitize_preview(&long, 32);
    assert_eq!(clipped.len(), 35);
    assert!(clipped.ends_with("..."));
    assert_eq!(clamp_probe_cooldown_secs(None), 15);
    assert_eq!(clamp_probe_cooldown_secs(Some(0)), 1);
    assert_eq!(clamp_probe_cooldown_secs(Some(9999)), 300);
}

#[test]
fn run_loop_backs_off_on_422_probe_failed_without_exiting_and_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_owned();
    let mut cfg = test_cfg(root, None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    cfg.poll_interval = Duration::from_millis(20);
    let shutdown = ShutdownControl::new(Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS), false);
    let quit = shutdown.clone();
    let server = thread::spawn(move || {
        let _guard = StopOnServerPanic(quit.clone());
        let mut completions = 0usize;
        let deadline = Instant::now() + Duration::from_secs(15);
        for _ in 0..24 {
            let (path, _bytes, mut stream) =
                accept_test_request_until(&listener, deadline, "probe_failed recovery");
            match path.as_str() {
                "/v1/capacity" => write_http_json(&mut stream, "200 OK", &resource_ack()),
                "/v1/resource-claim" => {
                    if completions >= 2 {
                        quit.request_force_stop();
                        write_http_json(&mut stream, "200 OK", &json!(null));
                        return completions;
                    }
                    let req = sample_req("lab725:holdout-check", b"{}");
                    let lease = ExecutionLease {
                        lease_id: format!("lease-000000000000000{}", completions + 1),
                        request_id: req.request_id.clone(),
                        worker_id: "worker-1".into(),
                        epoch: 1,
                        attempt: 1,
                        acquired_at: 100,
                        expires_at: 220,
                    };
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "request": req, "lease": lease }),
                    );
                }
                "/v1/start" => {
                    write_http_json(&mut stream, "200 OK", &json!({ "status": "started" }))
                }
                "/v1/complete" => {
                    completions += 1;
                    if completions == 1 {
                        write_http_json(
                            &mut stream,
                            "422 Unprocessable Entity",
                            &json!({
                                "error": "probe_failed",
                                "cooldown_secs": 1,
                                "fault_streak": 1
                            }),
                        );
                    } else {
                        write_http_json(
                            &mut stream,
                            "200 OK",
                            &json!({ "status": "completed", "probe": true }),
                        );
                    }
                }
                other => panic!("unexpected request path: {other}"),
            }
        }
        quit.request_force_stop();
        panic!("exceeded request budget");
    });

    let client = loopback_test_client(Duration::from_secs(5));
    let started = Instant::now();
    // Crucial: run_loop MUST NOT return Err(HttpStatus(422)) on probe_failed!
    run_loop(&client, &client, &cfg, &shutdown).unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "expected worker to wait server-advised 1s cooldown"
    );
    let completions = server.join().unwrap();
    assert_eq!(completions, 2);
    assert!(cfg.heartbeat_file.is_file());
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn non_probe_422_on_complete_remains_fatal_http_status_422() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let shutdown = ShutdownControl::new(Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS), false);
    let quit = shutdown.clone();
    let server = thread::spawn(move || {
        let _guard = StopOnServerPanic(quit.clone());
        let req = sample_req("lab725:holdout-check", b"{}");
        let lease = ExecutionLease {
            lease_id: "lease-0000000000000099".into(),
            request_id: req.request_id.clone(),
            worker_id: "worker-1".into(),
            epoch: 1,
            attempt: 1,
            acquired_at: 100,
            expires_at: 220,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        for _ in 0..8 {
            let (path, _bytes, mut stream) =
                accept_test_request_until(&listener, deadline, "non-probe 422");
            match path.as_str() {
                "/v1/capacity" => write_http_json(&mut stream, "200 OK", &resource_ack()),
                "/v1/resource-claim" => write_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({ "request": req, "lease": lease }),
                ),
                "/v1/start" => {
                    write_http_json(&mut stream, "200 OK", &json!({ "status": "started" }))
                }
                "/v1/complete" => {
                    write_http_json(
                        &mut stream,
                        "422 Unprocessable Entity",
                        &json!({ "error": "scope_mismatch" }),
                    );
                    return;
                }
                other => panic!("unexpected path: {other}"),
            }
        }
    });

    let client = loopback_test_client(Duration::from_secs(5));
    let result = tick(&client, &client, &cfg, &shutdown, false);
    assert_eq!(result, Err(ServiceError::HttpStatus(422)));
    join_test_http(server);
    assert_eq!(cfg.ledger.used(), (0, 0, 0));
}

#[test]
fn probe_cooldown_sleep_stops_immediately_on_drain_or_force_stop() {
    let dir = tempfile::tempdir().unwrap();
    let hb = dir.path().join("hb");
    let shutdown = ShutdownControl::new(Duration::from_secs(10), false);
    shutdown.request_drain();
    let started = Instant::now();
    sleep_probe_cooldown(Some(300), &hb, &shutdown);
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(hb.is_file());
}
