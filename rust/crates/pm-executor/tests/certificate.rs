#![cfg(target_os = "linux")]
use pm_executor::{
    certificate::export,
    verification::{Module, Verifier},
    Limits, TrustedBaseline,
};
use pm_verifier_domain::ExecutionClass::{EnvFault, ResourceLimit, Transport};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs, path::Path, sync::atomic::AtomicBool, time::Duration};
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
#[test]
fn only_return_rechecked_synthetic_artifacts() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let tool = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/certificate.sh"
    ));
    let checker = dir.join(".lake/build/bin/checklemma");
    fs::create_dir_all(checker.parent().unwrap()).unwrap();
    fs::create_dir_all(dir.join("base")).unwrap();
    fs::copy(tool, &checker).unwrap();
    let pin = "leanprover/lean4:v4.36.0";
    fs::write(dir.join("lean-toolchain"), pin).unwrap();
    fs::write(dir.join("lake-manifest.json"), b"{}").unwrap();
    fs::write(
        dir.join(".proofmesh-revision"),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .unwrap();
    let mut v = Verifier {
        lean: tool,
        lake: Some(tool),
        directory: dir,
        workspace_lock: &dir.join("workspace.lock"),
        baseline: TrustedBaseline {
            lean_toolchain: pin,
            lake_manifest_sha256: &sha(b"{}"),
            project_revision: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        },
        memory_mb: 512,
        threads: 1,
        limits: Limits {
            timeout: Duration::from_secs(5),
            output_bytes: 65536,
            address_space_bytes: 8 << 30,
        },
        sandbox: Default::default(),
    };
    let m = Module {
        source: "theorem Conjectures.Demo.Test : True := by trivial",
        target_module: Some("Conjectures.Demo.Test"),
        signatures: &["theorem Conjectures.Demo.Test : True"],
        allowed_imports: &BTreeSet::new(),
    };
    let hash = sha(m.source.as_bytes());
    let stop = AtomicBool::new(false);
    assert_eq!(
        export(&v, &m, "True", &hash, &AtomicBool::new(true)),
        Err(Transport)
    );
    assert_eq!(export(&v, &m, "False", &hash, &stop), Err(EnvFault));
    assert_eq!(export(&v, &m, "True", "bad", &stop), Err(EnvFault));
    let marker = dir.join("last-root");
    assert!(!marker.exists());
    for scenario in [
        "bad-prefix",
        "duplicate",
        "traversal",
        "missing",
        "symlink",
        "short",
        "malformed",
        "reject",
        "changed",
        "busy",
        "ok",
    ] {
        fs::write(dir.join("scenario"), scenario).unwrap();
        v.limits.timeout = if scenario == "busy" {
            Duration::from_millis(700)
        } else {
            Duration::from_secs(5)
        };
        let r = export(&v, &m, "True", &hash, &stop);
        let path = fs::read_to_string(&marker).unwrap();
        assert!(!Path::new(path.trim()).exists());
        fs::remove_file(&marker).unwrap();
        match scenario {
            "ok" => {
                let a = r.unwrap();
                assert_eq!(a.source_sha256, hash);
                assert_eq!(a.sha256, sha(b"KPRF\x01synthetic-Conjectures.Demo.Test"));
                assert_eq!(a.dependencies.len(), 1);
                assert_eq!(a.dependencies[0].module, "Aux");
                assert_eq!(a.dependencies[0].sha256, sha(b"KPRF\x01synthetic-Aux"));
            }
            "busy" => assert_eq!(r, Err(ResourceLimit)),
            _ => assert_eq!(r, Err(EnvFault), "{scenario}"),
        }
    }
}
