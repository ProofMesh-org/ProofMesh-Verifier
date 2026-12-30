#[test]
fn trusted_executor_is_process_local_and_never_persisted() {
    let dir = TempDir::new("trust-local");
    let sd = dir.path.to_str().unwrap();

    // Job 1 succeeds with explicit --trusted-executor w1.
    let req1 = make_request_json("job-1", "lean4:l1-glue");
    parse_stdout_json(&run_cli(&["enqueue", "--state-dir", sd], Some(&req1)));
    let claim1 = parse_stdout_json(&run_cli(
        &[
            "claim",
            "--state-dir",
            sd,
            "--worker",
            "w1",
            "--now",
            "10",
            "--ttl",
            "30",
        ],
        None,
    ));
    let lease1 = &claim1["lease"];
    let pass1 = serde_json::to_vec(&json!({
        "schema_version": 1,
        "request_id": "job-1",
        "project_id": "alpha",
        "bench_id": "lean4-proof",
        "manifest_version": "0.1.0",
        "work_id": "work-job-1",
        "work_version": 1,
        "delivery_id": "del-job-1",
        "capability": "lean4:l1-glue",
        "environment_id": "env-v1",
        "content_sha256": "c".repeat(64),
        "lease_id": lease1["lease_id"],
        "worker_id": "w1",
        "epoch": lease1["epoch"],
        "attempt": lease1["attempt"],
        "outcome": "passed",
        "trusted": true
    }))
    .unwrap();
    let done1 = parse_stdout_json(&run_cli(
        &[
            "complete",
            "--state-dir",
            sd,
            "--now",
            "15",
            "--trusted-executor",
            "w1",
        ],
        Some(&pass1),
    ));
    assert_eq!(done1["status"], "completed");

    // queue.json on disk must NEVER store trusted_executor.
    let on_disk = fs::read_to_string(dir.path.join("queue.json")).unwrap();
    assert!(
        !on_disk.contains("trusted_executor"),
        "trusted_executor leaked to queue.json: {on_disk}"
    );

    // Job 2: --offline-only rejects passed; subsequent flag-less call MUST ALSO reject.
    let req2 = make_request_json("job-2", "lean4:l1-glue");
    parse_stdout_json(&run_cli(&["enqueue", "--state-dir", sd], Some(&req2)));
    let claim2 = parse_stdout_json(&run_cli(
        &[
            "claim",
            "--state-dir",
            sd,
            "--worker",
            "w1",
            "--now",
            "20",
            "--ttl",
            "30",
        ],
        None,
    ));
    let lease2 = &claim2["lease"];
    let pass2 = serde_json::to_vec(&json!({
        "schema_version": 1,
        "request_id": "job-2",
        "project_id": "alpha",
        "bench_id": "lean4-proof",
        "manifest_version": "0.1.0",
        "work_id": "work-job-2",
        "work_version": 1,
        "delivery_id": "del-job-2",
        "capability": "lean4:l1-glue",
        "environment_id": "env-v1",
        "content_sha256": "c".repeat(64),
        "lease_id": lease2["lease_id"],
        "worker_id": "w1",
        "epoch": lease2["epoch"],
        "attempt": lease2["attempt"],
        "outcome": "passed",
        "trusted": true
    }))
    .unwrap();

    let denied_offline = run_cli(
        &[
            "complete",
            "--state-dir",
            sd,
            "--now",
            "25",
            "--offline-only",
        ],
        Some(&pass2),
    );
    assert!(!denied_offline.status.success());

    let denied_no_flag = run_cli(
        &["complete", "--state-dir", sd, "--now", "26"],
        Some(&pass2),
    );
    assert!(
        !denied_no_flag.status.success(),
        "flag-less complete must remain offline-only after prior --trusted-executor run"
    );
}
