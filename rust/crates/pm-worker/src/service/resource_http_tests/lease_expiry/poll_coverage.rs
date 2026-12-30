#[test]
fn long_poll_requires_fresh_coverage_and_charges_renew_response_delay() {
    use crate::service::{spawn_lease_renewer, stop_lease_renewer, RenewControl};
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1/renew", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let request = sample_req("lab725:holdout-check", b"{}");
    let lease = sample_lease(&request, 105);
    // Simulate a claim that waited longer than a TTL before assignment.
    let shutdown = ShutdownControl::new(Duration::from_secs(30), false);
    let control = RenewControl::new(shutdown, Instant::now());
    let client = build_renew_client(&url).unwrap();
    thread::scope(|scope| {
        let server = scope.spawn(|| {
            let mut stream = expect_http(&listener, "/v1/renew");
            let received = Instant::now();
            let mut renewed = lease.clone();
            renewed.expires_at = 115;
            thread::sleep(Duration::from_millis(350));
            write_http_json_with_time(&mut stream, "200 OK", &json!(renewed), Some(110_750));
            received
        });
        let before = Instant::now();
        let mut renewer = Some(
            spawn_lease_renewer(
                client,
                url,
                "test".into(),
                &lease,
                Duration::from_secs(2),
                dir.path().join("heartbeat"),
                &control,
            )
            .unwrap(),
        );
        let received = server.join().unwrap();
        let confirmed = control.deadline();
        stop_lease_renewer(&control, &mut renewer);
        // 4.25 seconds of coverage at send time, including the shutdown margin.
        assert!(confirmed >= before + Duration::from_millis(4100));
        assert!(confirmed <= received + Duration::from_millis(4250));
    });
}
