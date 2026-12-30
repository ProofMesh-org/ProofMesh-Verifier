#[test]
fn indexed_reader_observes_another_process_enqueue_and_claim() {
    use pm_verifier_contract::queue::{JobState, QueueError, QueueStore};

    let dir = TempDir::new("index");
    let sd = dir.path.to_str().unwrap();
    let store = QueueStore::in_state_dir(&dir.path);
    let id = "draft-legacy";
    assert!(matches!(
        store.read_status(id, Ok),
        Err(QueueError::UnknownJob(_))
    ));
    parse_stdout_json(&run_cli(
        &["enqueue", "--state-dir", sd],
        Some(&make_request_json(id, "lean4:l1")),
    ));
    assert!(store.claim_may_change(10));
    assert_eq!(store.read_status(id, Ok).unwrap().state, JobState::Queued);
    parse_stdout_json(&run_cli(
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
    for reader in [store, QueueStore::in_state_dir(&dir.path)] {
        assert_eq!(reader.active_count_for_worker("w1", || 39).unwrap(), 1);
        assert_eq!(reader.active_count_for_worker("w2", || 39).unwrap(), 0);
        assert_eq!(reader.read_status(id, Ok).unwrap().state, JobState::Leased);
        #[cfg(unix)]
        assert!(!reader.claim_may_change(39));
        assert!(reader.claim_may_change(40));
        assert_eq!(reader.active_count_for_worker("w1", || 40).unwrap(), 0);
    }
}

fn check_no_leftover_temps(dir: &Path) {
    let lock = fs::File::options()
        .write(true)
        .open(dir.join("queue.json.lock"))
        .unwrap();
    fs4::FileExt::try_lock(&lock).expect("CLI must release the persistent queue lock");
    for entry in fs::read_dir(dir).expect("read state dir") {
        let name = entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .to_string();
        assert!(!name.contains(".tmp-"), "leftover temp file: {name}");
        assert!(
            !name.ends_with(".lock") || name == "queue.json.lock",
            "unexpected lock file: {name}"
        );
    }
}

#[test]
fn multiprocess_concurrent_claim_issues_unique_leases_without_corruption() {
    let dir = TempDir::new("mp-claim");
    let sd = dir.path.to_str().unwrap();

    for i in 0..4 {
        let req = make_request_json(&format!("mp-job-{i}"), "lab725:holdout-check");
        parse_stdout_json(&run_cli(&["enqueue", "--state-dir", sd], Some(&req)));
    }

    // Spawn 8 independent CLI processes simultaneously trying to claim the 4 jobs.
    let mut children = Vec::new();
    for w in 0..8 {
        let child = Command::new(BIN)
            .args([
                "claim",
                "--state-dir",
                sd,
                "--worker",
                &format!("worker-{w}"),
                "--now",
                "100",
                "--ttl",
                "60",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn concurrent claim");
        children.push(child);
    }

    let mut claimed_jobs = std::collections::BTreeSet::new();
    let mut claimed_leases = std::collections::BTreeSet::new();
    let mut empty_count = 0usize;
    for child in children {
        let output = child.wait_with_output().expect("wait child");
        let val = parse_stdout_json(&output);
        match val["status"].as_str() {
            Some("claimed") => {
                let req_id = val["lease"]["request_id"].as_str().unwrap().to_string();
                let lease_id = val["lease"]["lease_id"].as_str().unwrap().to_string();
                assert!(
                    claimed_jobs.insert(req_id.clone()),
                    "duplicate claim for {req_id}"
                );
                assert!(
                    claimed_leases.insert(lease_id.clone()),
                    "duplicate lease_id {lease_id}"
                );
            }
            Some("empty") => empty_count += 1,
            other => panic!("unexpected claim status: {other:?}"),
        }
    }

    assert_eq!(claimed_jobs.len(), 4);
    assert_eq!(empty_count, 4);
    check_no_leftover_temps(&dir.path);
}
