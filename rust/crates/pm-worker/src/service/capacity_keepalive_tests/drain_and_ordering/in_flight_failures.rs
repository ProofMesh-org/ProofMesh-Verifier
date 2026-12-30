#[test]
fn draining_during_in_flight_keepalive_error_or_disconnect_reasserts_zero_slots_with_higher_seq() {
    for close_without_response in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_cfg(
            dir.path().to_owned(),
            Some("lab725:holdout-check"),
            Some("runner-v1"),
            None,
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.base = format!("http://{}/", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let (ka_inflight_tx, ka_inflight_rx) = mpsc::channel::<()>();
        let (drain_ready_tx, drain_ready_rx) = mpsc::channel::<()>();
        let short_ttl_ack = json!({"protocol":1,"resource_decline":true,"ttl_secs":1});

        let server = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            let (p1, _, h1, mut s1) =
                accept_test_request_headers_until(&listener, deadline, "initial capacity");
            assert_eq!(p1, "/v1/capacity");
            let init_hdr = h1[CAPACITY_SEQ_HEADER].clone();
            write_http_json(&mut s1, "200 OK", &short_ttl_ack);

            let (p2, b2, h2, mut s2) =
                accept_test_request_headers_until(&listener, deadline, "inflight keepalive");
            assert_eq!(p2, "/v1/capacity");
            let ka_hdr = h2[CAPACITY_SEQ_HEADER].clone();
            let ka_body: serde_json::Value = serde_json::from_slice(&b2).unwrap();
            assert_eq!(ka_body["available_slots"], 1);
            ka_inflight_tx.send(()).unwrap();
            drain_ready_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("drain transition signal");
            if close_without_response {
                drop(s2);
            } else {
                s2.write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
                drop(s2);
            }

            let (p3, b3, h3, mut s3) =
                accept_test_request_headers_until(&listener, deadline, "draining reassert");
            assert_eq!(p3, "/v1/capacity");
            let reassert_hdr = h3[CAPACITY_SEQ_HEADER].clone();
            let reassert_body: serde_json::Value = serde_json::from_slice(&b3).unwrap();
            write_http_json(&mut s3, "200 OK", &short_ttl_ack);
            (init_hdr, ka_hdr, reassert_hdr, reassert_body)
        });

        let client = loopback_test_client(Duration::from_secs(5));
        let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
        announce_capacity(&client, &cfg, 1, "ready", &shutdown, &Default::default())
            .unwrap()
            .unwrap();
        let mut ka_loop = CapacityKeepaliveLoop::new(CapacityKeepalive::from_cfg(&cfg, 1).unwrap());
        thread::sleep(Duration::from_millis(550));
        let ka_client = client.clone();
        let ka_token = cfg.token.clone();
        let ka_shutdown = shutdown.clone();
        let ka_thread =
            thread::spawn(move || ka_loop.maybe_refresh(&ka_client, &ka_token, &ka_shutdown));

        ka_inflight_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("keepalive in flight");
        shutdown.request_drain();
        drain_ready_tx.send(()).unwrap();
        assert_eq!(ka_thread.join().unwrap(), KeepaliveStep::Continue);

        let (init_hdr, ka_hdr, reassert_hdr, reassert_body) = join_test_http(server);
        assert_eq!(ka_hdr, init_hdr);
        let (init_boot, init_seq) = parse_seq_header(&init_hdr);
        let (reassert_boot, reassert_seq) = parse_seq_header(&reassert_hdr);
        assert_eq!(reassert_boot, init_boot);
        assert!(
            reassert_seq > init_seq,
            "draining re-assertion must carry strictly higher seq (close={close_without_response})"
        );
        assert_eq!(reassert_body["available_slots"], 0);
        assert_eq!(reassert_body["reason"], "draining");
        assert!(shutdown.is_draining_delivered());
        assert!(cfg.capacity_tracker.positive_snapshot().is_none());
    }
}
