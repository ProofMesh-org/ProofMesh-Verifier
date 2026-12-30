#[test]
fn tick_fetches_remote_runner_payload_and_executes_canonical_cli() {
    let dir = tempfile::tempdir().unwrap();
    let job_json = sample_runner_job_json("remote-run-1", 128, 1.0, 30, 16_384);
    let req = Request {
        request_id: "remote-run-1".into(),
        ..sample_req("lab725:holdout-check", job_json.as_bytes())
    };
    let lease = ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        request_id: req.request_id.clone(),
        worker_id: "worker-1".into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 100,
        expires_at: 220,
    };

    let result_json =
        canonical_runner_result_json("remote-run-1", "passed", true, None, true, "remote-ok");
    let script = dir.path().join("remote-runner.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\njob=\"\"\nout=\"\"\nart=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --job) job=\"$2\"; shift 2 ;;\n    --out) out=\"$2\"; shift 2 ;;\n    --artifacts-dir) art=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nif [ ! -f \"$job\" ] || [ ! -d \"$art\" ]; then echo 'missing cli args' >&2; exit 2; fi\nprintf '%s\\n' '{result_json}' > \"$out\"\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let canonical_script = fs::canonicalize(&script).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let req_srv = req.clone();
    let lease_srv = lease.clone();
    let job_srv = job_json.clone();
    let server = thread::spawn(move || {
        let mut saw_runner_payload = false;
        let mut completed_outcome = None;
        for _ in 0..3 {
            let (path, body, mut stream) = next_work_request(&listener);
            match path.as_str() {
                "/v1/resource-claim" => write_http_json(
                    &mut stream,
                    "200 OK",
                    &json!({ "request": req_srv, "lease": lease_srv }),
                ),
                "/v1/runner-payload" => {
                    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(parsed["request_id"], req_srv.request_id);
                    assert_eq!(parsed["lease_id"], lease_srv.lease_id);
                    saw_runner_payload = true;
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "request": req_srv, "job_json": job_srv }),
                    );
                }
                "/v1/complete" => {
                    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
                    completed_outcome = Some(receipt.outcome);
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &json!({ "status": "completed", "receipt": receipt }),
                    );
                }
                other => panic!("unexpected endpoint {other}"),
            }
        }
        (saw_runner_payload, completed_outcome)
    });

    let allowlist = BTreeSet::from([canonical_script.clone()]);
    let mut cfg = test_cfg(
        dir.path().to_path_buf(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(allowlist),
    );
    cfg.plans = None;
    cfg.local_runner = Some(LocalRunnerConfig {
        program: canonical_script,
        args: vec![],
        timeout_secs: 30,
        max_output_bytes: 16_384,
    });
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Ok(TickOutcome::Processed)
    );
    let (saw_runner_payload, completed_outcome) = server.join().unwrap();
    assert!(saw_runner_payload);
    assert_eq!(completed_outcome, Some(Outcome::Passed));
}
