#[test]
fn first_claim_waits_for_negotiated_tres_acknowledgement() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + TEST_SERVER_ACCEPT_LIMIT;
        let next =
            || accept_test_request_headers_until(&listener, deadline, "initial TRES negotiation");
        let (path, bytes, headers, mut stream) = next();
        assert_eq!(path, "/v1/capacity");
        let scalar: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(scalar.get("tres").is_none());
        let (boot, seq) = parse_seq_header(&headers[CAPACITY_SEQ_HEADER]);
        let mut reply = resource_ack();
        reply["tres_supported"] = json!(true);
        write_http_json(&mut stream, "200 OK", &reply);

        let (path, bytes, headers, mut stream) = next();
        assert_eq!(path, "/v1/capacity");
        assert_eq!(
            parse_seq_header(&headers[CAPACITY_SEQ_HEADER]),
            (boot, seq + 1)
        );
        let mut vector: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(vector["tres"]["cpu_millis_available"], 4000);
        vector.as_object_mut().unwrap().remove("tres");
        assert_eq!(vector, scalar);
        // Only the second acknowledgement enables dispatch IDs.
        reply["dispatch_ack"] = json!(true);
        write_http_json(&mut stream, "200 OK", &reply);

        let (path, _, headers, mut stream) = next();
        assert_eq!(path, "/v1/resource-claim");
        assert!(headers.contains_key("x-pm-dispatch-id"));
        write_http_json(&mut stream, "200 OK", &json!(null));
    });
    let client = loopback_test_client(Duration::from_secs(3));
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Ok(TickOutcome::Idle)
    );
    join_test_http(server);
    assert!(cfg
        .capacity_tracker
        .positive_snapshot()
        .unwrap()
        .body
        .get("tres")
        .is_some());
}

#[test]
fn scalar_server_without_tres_support_keeps_worker_polling() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + TEST_SERVER_ACCEPT_LIMIT;
        let mut reports = 0;
        let mut claims = 0;
        while claims < 3 {
            let (path, bytes, mut stream) =
                accept_test_request_until(&listener, deadline, "legacy capacity");
            match path.as_str() {
                "/v1/capacity" => {
                    reports += 1;
                    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    if body.get("tres").is_some() {
                        write_http_json(&mut stream, "422 Unprocessable Entity", &json!({}));
                    } else {
                        write_http_json(&mut stream, "200 OK", &resource_ack());
                    }
                }
                "/v1/resource-claim" => {
                    claims += 1;
                    write_http_json(&mut stream, "200 OK", &json!(null));
                }
                _ => panic!("unexpected path {path}"),
            }
        }
        reports
    });
    let client = loopback_test_client(Duration::from_secs(3));
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    for _ in 0..3 {
        assert_eq!(
            tick(&client, &client, &cfg, &shutdown, false),
            Ok(TickOutcome::Idle)
        );
    }
    assert_eq!(join_test_http(server), 3);
}

#[test]
fn tres_requires_positive_negotiation_and_resets_on_config_change_or_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + TEST_SERVER_ACCEPT_LIMIT;
        let mut seqs = vec![];
        for (i, vector) in [false, true, true, false, true, false, false]
            .into_iter()
            .enumerate()
        {
            let (path, bytes, headers, mut stream) =
                accept_test_request_headers_until(&listener, deadline, "negotiate TRES");
            assert_eq!(path, "/v1/capacity");
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body.get("tres").is_some(), vector, "report {i}");
            if vector {
                assert_eq!(body["tres"]["cpu_millis_total"], 4000);
            }
            seqs.push(parse_seq_header(&headers[CAPACITY_SEQ_HEADER]).1);
            let mut reply = resource_ack();
            if i < 4 {
                reply["tres_supported"] = json!(true);
            }
            if i == 4 {
                write_http_json(&mut stream, "422 Unprocessable Entity", &json!({}));
            } else {
                write_http_json(&mut stream, "200 OK", &reply);
            }
        }
        seqs
    });
    let client = loopback_test_client(Duration::from_secs(3));
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    for i in 0..4 {
        if i == 2 {
            cfg.config_id = "changed-config".into();
        }
        announce_capacity(&client, &cfg, 1, "ready", &shutdown, &Default::default())
            .unwrap()
            .unwrap();
    }
    assert_eq!(join_test_http(server), [1, 2, 3, 4, 5, 5, 6]);
    assert!(cfg
        .capacity_tracker
        .positive_snapshot()
        .unwrap()
        .body
        .get("tres")
        .is_none());
}

#[test]
fn tres_disconnect_renegotiates_and_scalar_rejection_is_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + TEST_SERVER_ACCEPT_LIMIT;
        for (i, vector) in [false, true, false, true, false].into_iter().enumerate() {
            let (_, bytes, mut stream) =
                accept_test_request_until(&listener, deadline, "connection reset");
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body.get("tres").is_some(), vector, "report {i}");
            match i {
                0 | 2 => {
                    let mut reply = resource_ack();
                    reply["tres_supported"] = json!(true);
                    write_http_json(&mut stream, "200 OK", &reply);
                }
                1 => drop(stream),
                _ => write_http_json(&mut stream, "422 Unprocessable Entity", &json!({})),
            }
        }
    });
    let client = loopback_test_client(Duration::from_secs(3));
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let report = || announce_capacity(&client, &cfg, 1, "ready", &shutdown, &Default::default());
    assert!(matches!(
        report(),
        Err(ServiceError::Transport | ServiceError::Disconnected)
    ));
    assert!(matches!(report(), Err(ServiceError::HttpStatus(422))));
    join_test_http(server);
}
