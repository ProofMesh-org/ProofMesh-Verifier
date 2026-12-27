use std::process::Command;

fn worker_binary() -> std::path::PathBuf {
    std::env::var_os("PM_NATIVE_TEST_DIR")
        .map(|dir| std::path::Path::new(&dir).join("pm-worker"))
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_pm-worker").into())
}

#[test]
fn version_matches_workspace_worker_without_credentials() {
    let out = Command::new(worker_binary())
        .arg("--version")
        .env_remove("PROOFMESH_TOKEN")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        env!("CARGO_PKG_VERSION")
    );
}

#[test]
fn help_prints_usage_without_retired_modes() {
    for flag in ["-h", "--help"] {
        let out = Command::new(worker_binary())
            .env_clear()
            .arg(flag)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flag}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.starts_with("Usage: pm-worker"));
        assert!(stdout.contains("--service"));
        assert!(stdout.contains("--healthcheck"));
        assert!(stdout.contains("--bundle-info"));
        assert!(!stdout.contains("--personal"));
        assert!(!stdout.contains("--probe-host"));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn native_bundle_matches_running_binary_and_rejects_retired_personal_mode() {
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    let path = worker_binary();
    let out = Command::new(&path)
        .env_clear()
        .arg("--bundle-info")
        .output()
        .unwrap();
    assert!(out.status.success());
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(doc["schema"], 2);
    assert_eq!(doc["artifact"], "pm-worker");
    assert_eq!(doc["architecture"], std::env::consts::ARCH);
    assert_eq!(doc["worker_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(doc["runtime"]["only_own"], true);
    assert_eq!(doc["files"]["pm-worker"]["size"], bytes.len());
    assert_eq!(
        doc["files"]["pm-worker"]["sha256"],
        format!("{:x}", Sha256::digest(bytes))
    );

    for args in [
        &["--personal"][..],
        &["--personal", "--once"],
        &["--personal", "--token", "secret-canary"],
        &["--shared-drafts"],
        &[
            "--probe-host",
            "--url",
            "http://127.0.0.1:1",
            "--worker-id",
            "fixture",
        ],
        &["--bundle-info", "--extra"],
    ] {
        let out = Command::new(&path).env_clear().args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).starts_with("Usage: pm-worker"));
        assert!(!String::from_utf8_lossy(&out.stderr).contains("secret-canary"));
    }
}
