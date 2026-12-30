use super::*;
use pm_verifier_contract::queue::{CompleteResult, QueueState, ResourceRetry, TrustPolicy};
use std::{net::TcpStream, path::Path};

fn wait_for_file(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(Instant::now() < deadline, "waiting for {path:?}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn two_slot_runner(root: &Path, listener: &TcpListener) -> ServiceConfig {
    let program = root.join("runner");
    let result = |id| canonical_runner_result_json(id, "passed", true, None, true, "ok");
    fs::write(
        &program,
        format!(
            r#"#!/bin/sh
if grep -q 'runner-first' "$2"; then
    touch "$0.running"
    while [ -f "$0.hold" ]; do sleep 0.01; done
    echo '{}' > "$4"
else
    echo '{}' > "$4"
fi
"#,
            result("runner-first"),
            result("runner-second")
        ),
    )
    .unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    let mut cfg = test_cfg(
        root.into(),
        Some("lab725:holdout-check"),
        Some("runner-v1"),
        Some(BTreeSet::from([program.clone()])),
    );
    fs::write(root.join("groups/cpu.max"), "200000 100000").unwrap();
    cfg.max_concurrency = 2;
    cfg.wait_secs = 20;
    cfg.base = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    cfg.plans = None;
    cfg.runner_max_mem_bytes = 32 << 30;
    cfg.local_runner = Some(LocalRunnerConfig {
        program,
        args: vec![],
        timeout_secs: 10,
        max_output_bytes: 16_384,
    });
    cfg
}

fn poll(listener: &TcpListener) -> TcpStream {
    poll_with_report(listener).0
}

fn poll_with_report(listener: &TcpListener) -> (TcpStream, serde_json::Value) {
    let (path, body, mut capacity) =
        accept_test_request_until(listener, Instant::now() + TEST_HTTP_LIMIT, "capacity");
    assert_eq!(path, "/v1/capacity");
    write_http_json(&mut capacity, "200 OK", &resource_ack());
    let (path, _, headers, stream) =
        accept_test_request_headers_until(listener, Instant::now() + TEST_HTTP_LIMIT, "long poll");
    assert_eq!(path, "/v1/resource-claim");
    assert_eq!(headers["x-pm-wait-secs"], "20");
    (stream, serde_json::from_slice(&body).unwrap())
}

fn assign(
    listener: &TcpListener,
    poll: TcpStream,
    queue: &mut QueueState,
    now: u64,
    id: &str,
    cpus: f64,
) -> ExecutionLease {
    let (lease, mut stream, payload) =
        pending_payload(listener, poll, queue, now, id, cpus, "same-config");
    write_http_json(&mut stream, "200 OK", &payload);
    lease
}

fn pending_payload(
    listener: &TcpListener,
    mut poll: TcpStream,
    queue: &mut QueueState,
    now: u64,
    id: &str,
    cpus: f64,
    config: &str,
) -> (ExecutionLease, TcpStream, serde_json::Value) {
    let job = sample_runner_job_json(id, 16_384, cpus, 10, 16_384);
    let request = Request {
        request_id: id.into(),
        ..sample_req("lab725:holdout-check", job.as_bytes())
    };
    queue.enqueue(request.clone()).unwrap();
    let lease = queue
        .claim_filtered("worker-1", &[], now, 120, |job| {
            job.resource_eligible("worker-1", Some(config), now)
        })
        .unwrap()
        .unwrap();
    assert_eq!(lease.attempt, 1);
    queue.enable_resources(&lease, config).unwrap();
    write_http_json(
        &mut poll,
        "200 OK",
        &json!({"request":request,"lease":lease}),
    );
    (
        lease,
        expect_http(listener, "/v1/runner-payload"),
        json!({"request":request,"job_json":job}),
    )
}

fn expect_pass(listener: &TcpListener, lease: &ExecutionLease) {
    let (path, body, mut stream) = next_work_request(listener);
    assert_eq!(path, "/v1/complete");
    let receipt: Receipt = serde_json::from_slice(&body).unwrap();
    assert_eq!(receipt.lease_id, lease.lease_id);
    assert_eq!(receipt.attempt, 1);
    assert_eq!(receipt.outcome, Outcome::Passed);
    write_http_json(
        &mut stream,
        "200 OK",
        &json!({"status":"completed","receipt":receipt}),
    );
}

include!("runner_admission.rs");
include!("memory_retry.rs");
include!("lean_timeouts.rs");
