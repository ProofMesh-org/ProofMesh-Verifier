#![cfg(all(target_os = "linux", feature = "closure-e2e"))]

use pm_executor::{
    closure::verify,
    verification::{Module, Verifier},
    Limits, TrustedBaseline,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet, env, fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command,
    sync::atomic::AtomicBool, time::Duration,
};
const PIN: &str = "leanprover/lean4:v4.36.0";
#[test]
fn real_closure() {
    let bin = PathBuf::from(
        env::var_os("PM_EXECUTOR_LEAN_BIN")
            .expect("closure-e2e requires PM_EXECUTOR_LEAN_BIN pointing to Lean 4.36.0 binaries"),
    );
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("project");
    let cache = root.path().join("cache");
    fs::create_dir(&dir).unwrap();
    fs::create_dir(&cache).unwrap();
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.join("lean-toolchain"), PIN).unwrap();
    fs::write(dir.join(".proofmesh-revision"), "a".repeat(40)).unwrap();
    fs::write(
        dir.join("lakefile.toml"),
        "name = 'fixture'\nversion = '0.0.1'\n",
    )
    .unwrap();
    let lean = bin.join("lean");
    let lake = bin.join("lake");
    {
        assert!(Command::new(&lake)
            .current_dir(&dir)
            .arg("update")
            .status()
            .unwrap()
            .success());
    }
    let sha = format!(
        "{:x}",
        Sha256::digest(fs::read(dir.join("lake-manifest.json")).unwrap())
    );
    let v = Verifier {
        lean: &lean,
        lake: Some(&lake),
        directory: &dir,
        workspace_lock: &root.path().join("workspace.lock"),
        baseline: TrustedBaseline {
            lean_toolchain: PIN,
            lake_manifest_sha256: &sha,
            project_revision: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        },
        sandbox: Default::default(),
        memory_mb: 512,
        threads: 1,
        limits: Limits {
            output_bytes: 65536,
            timeout: Duration::from_secs(30),
            address_space_bytes: pm_executor::UNLIMITED_ADDRESS_SPACE,
        },
    };

    let stop = AtomicBool::new(false);
    let mut plan: Value =
        serde_json::from_str(include_str!("../../../../tests/closure.json")).unwrap();
    if let Some(path) = env::var_os("PM_CLOSURE_FIXTURE") {
        plan = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    }
    plan["manifest"] = json!(sha);
    plan["revision"] = json!(v.baseline.project_revision);
    plan["toolchain"] = json!(PIN);
    let execute = |doc: &Value, cache: &std::path::Path| {
        let start = std::time::Instant::now();
        let s = doc.to_string();
        let allowed: BTreeSet<String> =
            serde_json::from_value(doc["allowed_imports"].clone()).unwrap();
        let m = Module {
            source: &s,
            allowed_imports: &allowed,
            signatures: &[doc["signature"].as_str().unwrap()],
            target_module: None,
        };
        let result = verify(&v, &m, cache, &stop);
        eprintln!(
            "closure {:?} {:?}",
            start.elapsed(),
            result
                .as_ref()
                .map(|x| (&x.verdict.ok, &x.verdict.diagnostic, x.compiled))
        );
        result
    };
    let run = |doc: &Value| execute(doc, &cache);
    let objects = || {
        let mut files = std::collections::BTreeMap::new();
        for e in fs::read_dir(&cache)
            .unwrap()
            .flatten()
            .filter(|e| e.path().is_dir())
        {
            for f in fs::read_dir(e.path())
                .unwrap()
                .flatten()
                .filter(|f| f.path().extension().is_some_and(|e| e == "olean"))
            {
                files.insert(f.path(), f.metadata().unwrap().modified().unwrap());
            }
        }
        files
    };
    let cold = run(&plan).unwrap();
    assert!(cold.verdict.ok);
    assert_eq!(cold.compiled, plan["modules"].as_array().unwrap().len());
    let before = objects();
    assert_eq!(before.len(), plan["modules"].as_array().unwrap().len());
    let warm = run(&plan).unwrap();
    assert!(warm.verdict.ok);
    assert_eq!(warm.compiled, 0);
    assert_eq!(warm.artifacts_sha256, cold.artifacts_sha256);
    assert_eq!(before, objects());
    if env::var_os("PM_CLOSURE_BENCH").is_some() {
        // Compare unrelated cold builds, excluding setup. The private cache
        // root owns the exclusive lock, so split roots give the control.
        let mut other = plan.clone();
        let a = other["modules"][0]["source"].as_str().unwrap();
        other["modules"][0]["source"] = json!(format!("{a}\n-- second build\n"));
        for split in [false, true] {
            let first = tempfile::tempdir().unwrap();
            let second = tempfile::tempdir().unwrap();
            for dir in [&first, &second] {
                fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            }
            let right = if split { second.path() } else { first.path() };
            let start = std::time::Instant::now();
            std::thread::scope(|scope| {
                let one = scope.spawn(|| execute(&plan, first.path()).unwrap().verdict.ok);
                assert!(execute(&other, right).unwrap().verdict.ok);
                assert!(one.join().unwrap());
            });
            eprintln!("two cold jobs split={split}: {:?}", start.elapsed());
        }
    }
    let mut changed = plan.clone();
    let src = changed["modules"][1]["source"].as_str().unwrap();
    changed["modules"][1]["source"] = json!(format!("{src}\n-- revised branch\n"));
    let incremental = run(&changed).unwrap();
    assert!(incremental.verdict.ok);
    assert_eq!(incremental.compiled, 2);
    assert_ne!(incremental.artifacts_sha256, cold.artifacts_sha256);
    let reverted = run(&plan).unwrap();
    assert!(reverted.verdict.ok);
    assert_eq!(reverted.compiled, 0);
    assert_eq!(reverted.artifacts_sha256, cold.artifacts_sha256);
    let mut bad = plan.clone();
    bad["modules"][0]["dependencies"] = json!(["PmClosureD"]);
    assert!(run(&bad).is_err());
    bad = plan.clone();
    bad["revision"] = json!("bad");
    assert!(run(&bad).is_err());
    bad = plan.clone();
    bad["toolchain"] = json!("leanprover/lean4:v4.35.0");
    assert!(run(&bad).is_err());
    bad = plan.clone();
    bad["manifest"] = json!("c".repeat(64));
    assert!(run(&bad).is_err());
    fs::write(before.keys().next().unwrap(), "damaged").unwrap();
    assert!(run(&plan).is_err());
}
