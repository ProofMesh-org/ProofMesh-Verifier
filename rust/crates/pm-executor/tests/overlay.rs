#![cfg(target_os = "linux")]
use pm_executor::{
    overlay::{prepare, Inventory},
    verification::{Module, Verifier},
    Limits, TrustedBaseline,
};
use pm_verifier_domain::ExecutionClass::{EnvFault, Transport};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::AtomicBool,
    thread,
    time::Duration,
};
const PIN: &str = "leanprover/lean4:v4.36.0";
// Computed by proofmesh.overlays.version_hash, independently of the Rust code.
const A: &str = "ExampleA@8bca675ea19f1a2a249e1d5a6b87d368583853b76a5798e7e7017843de19ee01";
const B: &str = "ExampleB@04e610a099df2e8125b00b0b740fabec05e93bd10d96277ccdfd47ffd0d107eb";
fn manifest(name: &str, source: &str, deps: &[&str]) -> Value {
    json!({"module_name":name,"source":source,"content_sha256":format!("{:x}",Sha256::digest(source)),"dependencies":deps,"toolchain":PIN,"mathlib_rev":null,"static_imports":[]})
}
fn fixture(bin: &Path, real: bool) {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("project");
    let cache = root.path().join("cache");
    fs::create_dir(&dir).unwrap();
    fs::create_dir(&cache).unwrap();
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.join("lean-toolchain"), PIN).unwrap();
    fs::write(
        dir.join(".proofmesh-revision"),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .unwrap();
    fs::write(
        dir.join("lakefile.toml"),
        "name = 'fixture'\nversion = '0.0.1'\n",
    )
    .unwrap();
    let lean = bin.join("lean");
    let lake = bin.join("lake");
    if real {
        assert!(Command::new(&lake)
            .current_dir(&dir)
            .arg("update")
            .status()
            .unwrap()
            .success());
    } else {
        fs::write(dir.join("lake-manifest.json"), "{}").unwrap();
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
        memory_mb: 512,
        threads: 1,
        limits: Limits {
            output_bytes: 65536,
            timeout: Duration::from_secs(30),
            address_space_bytes: 16 << 30,
        },
        sandbox: Default::default(),
    };
    let empty = BTreeSet::new();
    let inventory = Inventory {
        mathlib_rev: None,
        measured_builds: &empty,
        required_builds: &empty,
    };
    let stop = AtomicBool::new(false);
    let a = manifest("ExampleA", "theorem first : True := by trivial\n", &[]);
    let b = manifest(
        "ExampleB",
        "import ExampleA\ntheorem second : True := first\n",
        &[A],
    );
    let plan = [(A, &a), (B, &b)];
    for invalid in [
        vec![(B, &b)],
        vec![(A, &a), (A, &a)],
        vec![(B, &a)],
        vec![("../a", &a)],
    ] {
        assert!(matches!(
            prepare(&v, &cache, &invalid, &inventory, &stop),
            Err(EnvFault)
        ));
    }
    let mut malformed = a.clone();
    malformed["static_imports"] = json!(["Legacy"]);
    assert!(prepare(&v, &cache, &[(A, &malformed)], &inventory, &stop).is_err());
    assert!(matches!(
        prepare(&v, &cache, &plan, &inventory, &AtomicBool::new(true)),
        Err(Transport)
    ));
    assert!(prepare(&v, &dir, &plan, &inventory, &stop).is_err());
    assert_eq!(fs::read_dir(&cache).unwrap().count(), 0);
    let missing = BTreeSet::from([format!("Base@{}", "a".repeat(64))]);
    let mismatch = Inventory {
        required_builds: &missing,
        ..inventory
    };
    assert!(prepare(&v, &cache, &plan, &mismatch, &stop).is_err());
    let collision = BTreeSet::from([format!("ExampleA@{}", "a".repeat(64))]);
    let overlap = Inventory {
        required_builds: &collision,
        measured_builds: &collision,
        ..inventory
    };
    assert!(prepare(&v, &cache, &plan, &overlap, &stop).is_err());
    if !real {
        return;
    }
    let stale = cache.join(".pm-build-123456789abc");
    fs::create_dir(&stale).unwrap();
    fs::set_permissions(&stale, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(stale.join(".pm-staging"), b"").unwrap();
    let unrelated = cache.join(".pm-build-123456789xyz");
    fs::create_dir(&unrelated).unwrap();
    fs::set_permissions(&unrelated, fs::Permissions::from_mode(0o700)).unwrap();
    let batch = thread::scope(|s| {
        let first = s.spawn(|| prepare(&v, &cache, &plan, &inventory, &stop));
        let second = prepare(&v, &cache, &plan, &inventory, &stop).unwrap();
        first.join().unwrap().unwrap();
        second
    });
    let m = Module {
        source: "import ExampleB\ntheorem goal : True := second",
        signatures: &["theorem goal : True"],
        allowed_imports: &BTreeSet::from(["ExampleB".into()]),
        target_module: None,
    };
    assert!(!stale.exists());
    assert!(unrelated.exists());
    fs::remove_dir(&unrelated).unwrap();
    let collision = dir.join(".lake/build/lib/lean/ExampleA.olean");
    fs::create_dir_all(collision.parent().unwrap()).unwrap();
    fs::write(&collision, "conflict").unwrap();
    assert_eq!(
        v.verify_with_overlays(&m, &batch, &stop).execution_class,
        Some(EnvFault)
    );
    assert!(prepare(&v, &cache, &plan, &inventory, &stop).is_err());
    fs::remove_file(collision).unwrap();
    let verified = v.verify_with_overlays(&m, &batch, &stop);
    assert!(verified.ok, "{verified:?}");
    // Compile the same pinned sources independently with the previous executor.
    let legacy=Command::new(env::var_os("PM_EXECUTOR_PYTHON").unwrap_or_else(||"python3".into()))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."))
        .args(["-c",r#"import json,sys
from proofmesh.overlays import OverlayCache,overlay_profile
from proofmesh.verifier import Verifier,lean_overlays
bin,project,root,raw,source=sys.argv[1:]
manifest=json.loads(raw)
v=Verifier('lean',lean_bin=bin,project_dir=project,l1_sandbox='none',unsafe_host_l1=True)
profile=overlay_profile('leanprover/lean4:v4.36.0',None)
paths=OverlayCache(root).prepare(list(manifest),profile,['synthetic'],manifest.get,v.compile_overlay)
with lean_overlays(paths):
 result=v.verify(source,'theorem goal : True',allowed_imports=('ExampleB',))
 print(int(result.ok),int(result.guard_ok),int(result.compiler_checked),result.execution_class or 'OK')"#])
        .arg(bin).arg(&dir).arg(root.path().join("legacy")).arg(json!({(A):a,(B):b}).to_string()).arg(m.source).output().unwrap();
    assert!(
        legacy.status.success(),
        "{}",
        String::from_utf8_lossy(&legacy.stderr)
    );
    assert_eq!(String::from_utf8(legacy.stdout).unwrap().trim(), "1 1 1 OK");
    let failed = manifest("Broken", "theorem failGoal : False := by trivial", &[]);
    let id = format!("Broken@{}", failed["content_sha256"].as_str().unwrap());
    assert!(prepare(&v, &cache, &[(&id, &failed)], &inventory, &stop).is_err());
    let files = fs::read_dir(&cache)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(files.len(), 3); // lock + two published objects
    let artifact = files
        .iter()
        .map(|p| p.join("ExampleA.olean"))
        .find(|p| p.is_file())
        .unwrap();
    fs::write(&artifact, "damaged").unwrap();
    assert_eq!(
        v.verify_with_overlays(&m, &batch, &stop).execution_class,
        Some(EnvFault)
    );
    assert!(prepare(&v, &cache, &plan, &inventory, &stop).is_err());
}
#[test]
fn invalid_manifests_stop_before_launch() {
    fixture(Path::new("/absent"), false);
}
#[test]
#[ignore = "requires pinned Lean/Lake 4.36.0 and Python reference"]
fn concurrent_real_overlays() {
    fixture(
        &PathBuf::from(env::var_os("PM_EXECUTOR_LEAN_BIN").unwrap()),
        true,
    );
}
