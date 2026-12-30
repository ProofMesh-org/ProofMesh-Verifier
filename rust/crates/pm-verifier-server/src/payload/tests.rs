use super::*;
use pm_verifier_contract::queue::QueueError;
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt};

fn sample_payload(request_id: &str, source: &str) -> LeanPayload {
    LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: request_id.into(),
            project_id: "alpha".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id: "w-1".into(),
            work_version: 1,
            delivery_id: "d-1".into(),
            capability: "lean4:l1".into(),
            environment_id: "lean436".into(),
            content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
        },
        source: source.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: Some(BTreeSet::from(["Init".into(), "Mathlib".into()])),
        required_modules: Default::default(),
        target_module: None,
        allow_sorry: false,
        resource_hint: None,
        submitter_member_id: None,
    }
}

#[test]
fn large_standalone_l1_glue_round_trips_without_truncation() {
    let td = tempfile::tempdir().unwrap();
    let store = PayloadStore::new(td.path());
    let signature = format!("theorem goal (child : True){}: True", " ".repeat(33_000));
    let source = format!("{signature} := by exact child\n");
    let mut payload = sample_payload("large-glue", &source);
    payload.signatures = vec![signature];
    payload.validate().unwrap();
    store.store(&payload).unwrap();
    assert_eq!(store.load(&payload.request).unwrap().unwrap(), payload);

    payload.request.capability = "lean4:l1-glue".into();
    payload.validate().unwrap();
    payload.request.capability = "lean4:l1-draft".into();
    assert_eq!(payload.validate(), Err("invalid signatures"));
    payload.allow_sorry = true;
    assert_eq!(payload.validate(), Err("invalid signatures"));
    payload.allow_sorry = false;
    payload.request.capability = "lean4:l1".into();
    payload.target_module = Some("Demo".into());
    assert_eq!(payload.validate(), Err("invalid signatures"));
    payload.target_module = None;
    payload.signatures.push("theorem other : True".into());
    assert_eq!(payload.validate(), Err("invalid signatures"));
}

#[test]
fn sidecar_permissions_symlink_rejection_and_cleanup() {
    let td = tempfile::tempdir().unwrap();
    let store = PayloadStore::new(td.path());
    let payload = sample_payload("payload-job-1", "theorem goal : True := by trivial\n");
    payload.validate().unwrap();
    store.store(&payload).unwrap();

    let dir_mode = fs::metadata(&store.dir).unwrap().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let path = store.payload_path(&payload.request.request_id);
    let file_mode = fs::metadata(&path).unwrap().mode() & 0o777;
    assert_eq!(file_mode, 0o600);
    assert_eq!(store.load(&payload.request).unwrap(), Some(payload.clone()));

    let target = td.path().join("target.json");
    fs::write(&target, b"{}").unwrap();
    fs::remove_file(&path).unwrap();
    symlink(&target, &path).unwrap();
    assert!(matches!(
        store.load(&payload.request),
        Err(QueueError::CorruptState(_))
    ));

    store.remove(&payload.request.request_id);
    assert_eq!(store.load(&payload.request).unwrap(), None);
}

#[test]
fn rejects_hash_mismatch_and_unknown_executable_fields() {
    let mut bad = sample_payload("bad-hash", "theorem goal : True := by trivial\n");
    bad.source = "theorem goal : True := by decide\n".into();
    assert!(bad.validate().is_err());

    let with_lean_path = serde_json::json!({
        "request": bad.request,
        "source": "theorem goal : True := by trivial\n",
        "signatures": ["theorem goal : True"],
        "lean": "/bin/sh"
    });
    assert!(serde_json::from_value::<LeanPayload>(with_lean_path).is_err());
}

#[test]
fn closure_payload_requires_its_dedicated_shape_and_disallows_drafts() {
    let source = r#"{"policy":"closure-v1"}"#;
    let mut payload = sample_payload("closure-job", source);
    payload.request.capability = "lean4:closure-v1".into();
    payload.signatures = vec!["theorem exported : True".into()];
    payload.allowed_imports = Some(BTreeSet::new());
    payload.validate().unwrap();
    payload.source = r#"{"policy":"closure-v1","modules":[{"source":"import Mathlib.Data.Nat.Basic\ntheorem x : True := by trivial"}],"consumer":"import PmClosureA"}"#.into();
    assert!(payload.requires_mathlib());
    payload.source = payload
        .source
        .replace("import Mathlib", "/- note -/ import Mathlib");
    assert!(payload.requires_mathlib());
    payload.source = payload.source.replace("Mathlib.Data.Nat.Basic", "Init");
    assert!(!payload.requires_mathlib());
    payload.source = source.into();
    payload.allowed_imports = None;
    assert!(payload.validate().is_err());
    payload.allowed_imports = Some(BTreeSet::new());

    payload.allow_sorry = true;
    assert!(payload.validate().is_err());
    payload.allow_sorry = false;
    payload.target_module = Some("PmClosure.Consumer".into());
    assert!(payload.validate().is_err());
    payload.target_module = None;
    payload.signatures.clear();
    assert!(payload.validate().is_err());
}

#[test]
fn requires_mathlib_inspects_comment_masked_source_and_missing_allowlist() {
    let mut init_only =
        sample_payload("init-1", "import Init\ntheorem goal : True := by trivial\n");
    init_only.allowed_imports = Some(BTreeSet::from(["Init".into()]));
    assert!(!init_only.requires_mathlib());

    // Commented-out Mathlib import does not force Mathlib heap.
    let mut commented = sample_payload(
        "init-2",
        "/- import Mathlib -/\nimport Init\ntheorem goal : True := by trivial\n",
    );
    commented.allowed_imports = Some(BTreeSet::from(["Init".into()]));
    assert!(!commented.requires_mathlib());

    // Real Mathlib import in source (including Basic.lean:578-585 close) forces Mathlib.
    let mut hidden_mathlib = sample_payload(
        "mathlib-1",
        "/-/- -/\nimport Mathlib\n-- -/\ntheorem goal : True := by trivial\n",
    );
    hidden_mathlib.allowed_imports = Some(BTreeSet::from(["Init".into()]));
    assert!(hidden_mathlib.requires_mathlib());

    // Unbalanced comment or omitted allowed_imports fails closed to Mathlib=true.
    let mut unbalanced = sample_payload(
        "mathlib-2",
        "/- unclosed\ntheorem goal : True := by trivial\n",
    );
    unbalanced.allowed_imports = Some(BTreeSet::from(["Init".into()]));
    assert!(unbalanced.requires_mathlib());

    let mut missing_allowlist = sample_payload("mathlib-3", "theorem goal : True := by trivial\n");
    missing_allowlist.allowed_imports = None;
    assert!(missing_allowlist.requires_mathlib());
}

#[test]
fn gc_orphans_removes_unreferenced_sidecars_and_keeps_live_ones() {
    let td = tempfile::tempdir().unwrap();
    let store = PayloadStore::new(td.path());
    let live = sample_payload("live-job", "theorem goal : True := by trivial\n");
    let orphan = sample_payload("orphan-job", "theorem goal : True := by trivial\n");
    store.store(&live).unwrap();
    store.store(&orphan).unwrap();
    let live_ids = BTreeSet::from(["live-job".to_owned()]);
    assert_eq!(store.gc_orphans(&live_ids), 1);
    assert!(store.load(&live.request).unwrap().is_some());
    assert!(store.load(&orphan.request).unwrap().is_none());
}

fn sample_runner_payload(request_id: &str, job_json: &str) -> RunnerPayload {
    RunnerPayload {
        request: Request {
            schema_version: 1,
            request_id: request_id.into(),
            project_id: "alpha".into(),
            bench_id: "parity-725".into(),
            manifest_version: "0.1.0".into(),
            work_id: "w-1".into(),
            work_version: 1,
            delivery_id: "d-1".into(),
            capability: "lab725:holdout-check".into(),
            environment_id: "runner-v1".into(),
            content_sha256: hex::encode(Sha256::digest(job_json.as_bytes())),
        },
        job_json: job_json.into(),
    }
}

#[test]
fn runner_payload_store_validates_schema_enforces_0600_and_gc_orphans() {
    let td = tempfile::tempdir().unwrap();
    let store = RunnerPayloadStore::new(td.path());
    let job_json = r#"{"schema_version":1,"job_id":"run-1","runner_kind":"lab_probe","params":{"n":10},"timeout_secs":30,"resource_limits":{"max_memory_mb":256,"max_cpus":1,"max_output_bytes":65536,"network":"none"},"request_id":"run-1"}"#;
    let payload = sample_runner_payload("run-1", job_json);
    payload.validate().unwrap();
    store.store(&payload).unwrap();

    assert_eq!(fs::metadata(&store.dir).unwrap().mode() & 0o777, 0o700);
    let path = store.payload_path("run-1");
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    assert_eq!(store.load(&payload.request).unwrap(), Some(payload.clone()));

    // Symlink rejected via O_NOFOLLOW.
    let target = td.path().join("target.json");
    fs::write(&target, b"{}").unwrap();
    fs::remove_file(&path).unwrap();
    symlink(&target, &path).unwrap();
    assert!(matches!(
        store.load(&payload.request),
        Err(QueueError::CorruptState(_))
    ));

    // Validation rejects lean4:* capability, digest mismatch, network:false, dup keys, request_id mismatch.
    let mut lean_cap = payload.clone();
    lean_cap.request.capability = "lean4:l1".into();
    assert!(lean_cap.validate().is_err());

    let mut bad_hash = payload.clone();
    bad_hash.job_json = format!("{job_json} ");
    assert!(bad_hash.validate().is_err());

    let bad_net = sample_runner_payload("run-1", &job_json.replace("\"none\"", "false"));
    assert!(bad_net.validate().is_err());

    let wrong_rid = sample_runner_payload("run-2", job_json);
    assert!(wrong_rid.validate().is_err());

    // gc_orphans sweeps unreferenced runner payloads.
    store.remove("run-1");
    let live_json = job_json.replace("run-1", "run-live");
    let orphan_json = job_json.replace("run-1", "run-orphan");
    let live = sample_runner_payload("run-live", &live_json);
    let orphan = sample_runner_payload("run-orphan", &orphan_json);
    store.store(&live).unwrap();
    store.store(&orphan).unwrap();
    assert_eq!(store.gc_orphans(&BTreeSet::from(["run-live".into()])), 1);
    assert!(store.load(&live.request).unwrap().is_some());
    assert!(store.load(&orphan.request).unwrap().is_none());
}
