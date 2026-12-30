#[test]
fn gateway_502_on_start_never_declines_and_never_leaks_reservation() {
    for drain_on_start in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(dir.path().to_owned(), None, None, None);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let request = sample_req("lab725:holdout-check", b"{}");
        let lease = sample_lease(&request, 220);
        let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
        let drain_trigger = shutdown.clone();
        let server = thread::spawn(move || {
            serve_lease(&listener, &request, &lease);

            let mut stream = expect_http(&listener, "/v1/start");
            if drain_on_start {
                drain_trigger.request_drain();
            }
            write_http_gateway_502(&mut stream);

            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_millis(200);
            while Instant::now() < deadline {
                if let Ok((stream, _)) = listener.accept() {
                    let (path, _, _) = read_http_req(stream);
                    panic!("unexpected post-502-start request (drain={drain_on_start}): {path}");
                }
                thread::sleep(Duration::from_millis(5));
            }
        });
        let client = loopback_test_client(Duration::from_secs(5));
        let renew_client = build_renew_client(&cfg.base).unwrap();
        let result = tick(&client, &renew_client, &cfg, &shutdown, false);
        if drain_on_start {
            assert_eq!(result, Ok(TickOutcome::Stopped));
        } else {
            assert_eq!(result, Err(ServiceError::HttpStatus(502)));
            assert!(result.unwrap_err().is_transient());
        }
        join_test_http(server);
        assert_eq!(cfg.ledger.used(), (0, 0, 0));
    }
}
