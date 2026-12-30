fn sample_job(request_id: &str, digest_ch: char) -> Value {
    json!({
        "schema_version": 1,
        "request_id": request_id,
        "project_id": "alpha",
        "bench_id": "lean4-proof",
        "manifest_version": "0.1.0",
        "work_id": "w-1",
        "work_version": 1,
        "delivery_id": "d-1",
        "capability": "lean4:l1",
        "environment_id": "lean436",
        "content_sha256": digest_ch.to_string().repeat(64),
    })
}

fn sample_lean_payload(
    request_id: &str,
    capability: &str,
    source: &str,
    allow_sorry: bool,
    submitter: Option<&str>,
) -> Value {
    let mut val = json!({
        "request": {
            "schema_version": 1,
            "request_id": request_id,
            "project_id": "task-1",
            "bench_id": "lean4-proof",
            "manifest_version": "1",
            "work_id": "node-1",
            "work_version": 1,
            "delivery_id": request_id,
            "capability": capability,
            "environment_id": "lean436",
            "content_sha256": hex::encode(Sha256::digest(source.as_bytes())),
        },
        "source": source,
        "signatures": ["theorem goal : True"],
        "allowed_imports": ["Mathlib"],
        "allow_sorry": allow_sorry,
    });
    if let Some(m) = submitter {
        val["submitter_member_id"] = json!(m);
    }
    val
}

fn make_receipt(claimed: &Value, outcome: &str, failure_class: Option<&str>) -> Value {
    let mut r = claimed["request"].clone();
    let lease = &claimed["lease"];
    let trusted = matches!(outcome, "passed" | "failed");
    r.as_object_mut().unwrap().extend(
        json!({
            "lease_id": lease["lease_id"],
            "worker_id": lease["worker_id"],
            "epoch": lease["epoch"],
            "attempt": lease["attempt"],
            "outcome": outcome,
            "failure_class": failure_class,
            "trusted": trusted,
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    r
}
