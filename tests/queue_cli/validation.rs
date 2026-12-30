#[test]
fn stdin_preview_and_strict_cli_error_handling() {
    let lean = include_bytes!("../../examples/lean4-proof.json");
    let out = run_cli(&[], Some(lean));
    let val = parse_stdout_json(&out);
    assert_eq!(val["execution"], "not_run");
    assert_eq!(val["verdict"], Value::Null);

    // Unknown flag and conflicting flags must fail to stderr with empty stdout.
    let bad_flag = run_cli(&["reap", "--state-dir", "x", "--now", "1", "--bogus"], None);
    assert!(!bad_flag.status.success());
    assert!(bad_flag.stdout.is_empty());
    assert!(!bad_flag.stderr.is_empty());

    let conflict = run_cli(
        &[
            "complete",
            "--state-dir",
            "x",
            "--now",
            "1",
            "--offline-only",
            "--trusted-executor",
            "w1",
        ],
        None,
    );
    assert!(!conflict.status.success());
    assert!(conflict.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&conflict.stderr);
    assert!(stderr.contains("mutually exclusive"), "{stderr}");
}

#[test]
fn cli_rejects_mismatched_max_attempts_on_existing_queue() {
    let dir = TempDir::new("max-attempts");
    let sd = dir.path.to_str().unwrap();
    let req1 = make_request_json("ma-1", "lean4:l1");
    parse_stdout_json(&run_cli(
        &["enqueue", "--state-dir", sd, "--max-attempts", "2"],
        Some(&req1),
    ));

    let req2 = make_request_json("ma-2", "lean4:l1");
    let mismatch = run_cli(
        &["enqueue", "--state-dir", sd, "--max-attempts", "5"],
        Some(&req2),
    );
    assert!(!mismatch.status.success());
    let stderr = String::from_utf8_lossy(&mismatch.stderr);
    assert!(stderr.contains("max_attempts mismatch"), "{stderr}");
}
