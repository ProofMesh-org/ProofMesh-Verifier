use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_pm-verifier-contract");

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "pm-verifier-cli-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_cli(args: &[&str], stdin_bytes: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = cmd.spawn().expect("spawn verifier cli");
    if let Some(bytes) = stdin_bytes {
        child
            .stdin
            .as_mut()
            .expect("stdin pipe")
            .write_all(bytes)
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait cli")
}

fn make_request_json(request_id: &str, capability: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schema_version": 1,
        "request_id": request_id,
        "project_id": "alpha",
        "bench_id": "lean4-proof",
        "manifest_version": "0.1.0",
        "work_id": format!("work-{request_id}"),
        "work_version": 1,
        "delivery_id": format!("del-{request_id}"),
        "capability": capability,
        "environment_id": "env-v1",
        "content_sha256": "c".repeat(64)
    }))
    .unwrap()
}

fn parse_stdout_json(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "expected success, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("valid JSON stdout")
}

#[test]
fn stdin_preview_and_strict_cli_error_handling() {
    let lean = include_bytes!("../examples/lean4-proof.json");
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
