use super::*;

fn capacity(cpu: u64, mem: u64) -> Value {
    json!({
        "protocol": 1, "config_id": "config-1", "mathlib": true, "reason": "ready",
        "max_slots": 4, "available_slots": 4,
        "tres": {
            "cpu_millis_total": cpu, "cpu_millis_available": cpu,
            "mem_mib_total": mem, "mem_mib_available": mem
        }
    })
}

async fn advertise(router: &Router, cpu: u64, mem: u64) {
    post_ok(
        router,
        WORKER_TOKEN,
        "/v1/capacity",
        Some(capacity(cpu, mem)),
    )
    .await;
}

fn hinted(id: &str, lane: &str, mem: u64, duration: u64) -> Value {
    let mut body = sample_lean_payload(
        id,
        lane,
        "theorem goal : True := by trivial\n",
        false,
        Some("alice"),
    );
    body["allowed_imports"] = json!(["Init"]);
    body["resource_hint"] = json!({
        "cpu_millis": if mem == 1024 {1000} else {2000},
        "mem_mib": mem, "est_duration_secs": duration
    });
    body
}

async fn submit(router: &Router, body: Value) {
    post_ok(router, HOST_TOKEN, "/v1/enqueue-lean", Some(body)).await;
}

async fn claim(router: &Router) -> Value {
    post_ok(router, WORKER_TOKEN, "/v1/resource-claim", None).await
}

async fn snapshot(router: &Router) -> Value {
    let (code, _, value) =
        send_json(router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    value
}

fn sized(id: &str, lane: &str, cpu: u64, mem: u64, duration: u64) -> Value {
    let mut payload = hinted(id, lane, mem, duration);
    payload["resource_hint"]["cpu_millis"] = json!(cpu);
    payload
}

async fn sequenced_report(router: &Router, report: &Value, seq: &str) {
    let (status, _, reply) = send_req(
        router,
        Method::POST,
        "/v1/capacity",
        Some(WORKER_TOKEN),
        &[("x-pm-capacity-seq", seq)],
        Some(report.clone()),
    )
    .await;
    assert_eq!(status, Code::OK);
    assert_eq!(reply["tres_supported"], true);
}

async fn submit_runner(router: &Router, id: &str, cpus: f64) {
    submit_sized_runner(router, id, cpus, 256).await;
}

async fn submit_sized_runner(router: &Router, id: &str, cpus: f64, mem_mib: u64) {
    let mut request = sample_job(id, 'a');
    request["capability"] = json!("lab725:holdout-check");
    request["environment_id"] = json!("runner-v1");
    let job = json!({
        "schema_version":1, "job_id":id, "request_id":id, "runner_kind":"lab_probe",
        "params":{"n":10}, "timeout_secs":30,
        "resource_limits":{"max_memory_mb":mem_mib, "max_cpus":cpus, "max_output_bytes":65536, "network":"none"}
    }).to_string();
    request["content_sha256"] = json!(hex::encode(Sha256::digest(&job)));
    post_ok(
        router,
        HOST_TOKEN,
        "/v1/enqueue-runner",
        Some(json!({"request":request,"job_json":job})),
    )
    .await;
}

async fn two_cpu_runner(router: &Router) {
    let mut report = capacity(2000, 32768);
    report["max_slots"] = json!(2);
    report["available_slots"] = json!(2);
    report["mathlib"] = json!(false);
    post_ok(router, WORKER_TOKEN, "/v1/capacity", Some(report)).await;
}

mod resource_limit;
mod runner;

// Keep the existing test names by sharing this module across files.
include!("reservations.rs");
include!("reports_and_hints.rs");
include!("probes_and_quotas.rs");
include!("runner_cpu.rs");
