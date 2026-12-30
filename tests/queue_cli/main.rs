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

// Keep these tests at the crate root so their names stay unqualified.
include!("validation.rs");
include!("concurrency.rs");
include!("trust.rs");
