//! Opt-in real Lean/Mathlib experiment for Lean's incremental header snapshot.
//! This intentionally is not a production execution path and is ignored by default.

#![cfg(target_os = "linux")]

use pm_executor::{
    verification::{Module, Verifier},
    Limits, SandboxPolicy, TrustedBaseline, UNLIMITED_ADDRESS_SPACE,
};
use pm_verifier_domain::ExecutionClass;
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

const LEAN_TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const MATHLIB_REVISION: &str = "fc4f59e577feb1a4956671bc04ac18aaaf8cd842";
const MATHLIB_MANIFEST_SHA256: &str =
    "11887e45895bc6c521059db7957e78e9fd7aec1884e8c931db4a42be6c1af9b5";
const IMPORTS: &[&str] = &["Mathlib"];

fn required_path(name: &str) -> PathBuf {
    let value = env::var_os(name).unwrap_or_else(|| panic!("set {name} to an absolute path"));
    let path = PathBuf::from(value);
    assert!(path.is_absolute(), "{name} must be absolute");
    path
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn shell_quote(path: &Path) -> String {
    let path = path.to_string_lossy();
    format!("'{}'", path.replace('\'', "'\\''"))
}

fn hash_file(path: &Path) -> String {
    sha256(&fs::read(path).unwrap())
}

fn percentile<T: Ord + Copy>(values: &[T], percentile: f64) -> T {
    let mut values = values.to_vec();
    values.sort_unstable();
    let rank = ((percentile * values.len() as f64).ceil() as usize).max(1);
    values[rank.saturating_sub(1).min(values.len() - 1)]
}

fn median_u128(values: &[u128]) -> f64 {
    let mut values = values.to_vec();
    values.sort_unstable();
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        (values[middle - 1] as f64 + values[middle] as f64) / 2.0
    } else {
        values[middle] as f64
    }
}

fn median_u64(values: &[u64]) -> f64 {
    let mut values = values.to_vec();
    values.sort_unstable();
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        (values[middle - 1] as f64 + values[middle] as f64) / 2.0
    } else {
        values[middle] as f64
    }
}

fn median_i128(values: &[i128]) -> f64 {
    let mut values = values.to_vec();
    values.sort_unstable();
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        (values[middle - 1] as f64 + values[middle] as f64) / 2.0
    } else {
        values[middle] as f64
    }
}

fn make_verifier<'a>(
    lean: &'a Path,
    lake: &'a Path,
    workspace: &'a Path,
    baseline: TrustedBaseline<'a>,
    workspace_lock: &'a Path,
) -> Verifier<'a> {
    Verifier {
        lean,
        lake: Some(lake),
        directory: workspace,
        baseline,
        memory_mb: 8192,
        threads: 1,
        limits: Limits {
            timeout: Duration::from_secs(90),
            output_bytes: 65_536,
            address_space_bytes: UNLIMITED_ADDRESS_SPACE,
        },
        workspace_lock,
        sandbox: SandboxPolicy::Direct {
            readonly_stdin: true,
        },
    }
}

fn print_summary(label: &str, elapsed: &[u128], rss: &[u64]) {
    println!(
        "summary case={label} N={} elapsed_p50_ms={} elapsed_p95_ms={} rss_p50_kb={} rss_p95_kb={}",
        elapsed.len(),
        median_u128(elapsed),
        percentile(elapsed, 0.95),
        median_u64(rss),
        percentile(rss, 0.95),
    );
}

#[test]
#[ignore = "requires a trusted Lean 4.36.0 + Mathlib v4.36.0 workspace; run with PM57_* environment variables"]
fn real_mathlib_header_snapshot_preserves_verdict_and_reports_latency() {
    let workspace = required_path("PM57_MATHLIB_DIR");
    let lean = required_path("PM57_LEAN_BIN");
    let lake = required_path("PM57_LAKE_BIN");
    assert!(workspace.is_dir());
    assert!(lean.is_file());
    assert!(lake.is_file());

    let toolchain = fs::read_to_string(workspace.join("lean-toolchain")).unwrap();
    assert_eq!(toolchain.trim(), LEAN_TOOLCHAIN);
    let revision = String::from_utf8(
        Command::new("git")
            .args(["-C", workspace.to_str().unwrap(), "rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    assert_eq!(
        revision, MATHLIB_REVISION,
        "unexpected Mathlib source revision"
    );
    assert_eq!(
        fs::read_to_string(workspace.join(".proofmesh-revision"))
            .unwrap()
            .trim(),
        revision,
        "the trusted workspace revision marker must match the checkout"
    );
    let manifest = fs::read(workspace.join("lake-manifest.json")).unwrap();
    let manifest_sha = sha256(&manifest);
    assert_eq!(manifest_sha, MATHLIB_MANIFEST_SHA256);
    let workspace_lock = workspace.join(".workspace.lock");
    let baseline = TrustedBaseline {
        lean_toolchain: LEAN_TOOLCHAIN,
        lake_manifest_sha256: &manifest_sha,
        project_revision: &revision,
    };

    let lean_path = Command::new(&lake)
        .args(["env", "/usr/bin/printenv", "LEAN_PATH"])
        .current_dir(&workspace)
        .env_clear()
        .output()
        .expect("could not resolve trusted Mathlib LEAN_PATH through Lake");
    assert!(lean_path.status.success());
    let lean_path = String::from_utf8(lean_path.stdout).unwrap();
    let lean_path = lean_path.trim_end();
    assert!(!lean_path.is_empty());

    let snapshot_dir = tempfile::tempdir().unwrap();
    let snapshot = snapshot_dir.path().join("mathlib-header.snapshot");
    let seed_start = Instant::now();
    let mut seed = Command::new(&lean)
        .args([
            "-M",
            "8192",
            "-j",
            "1",
            "-DmaxHeartbeats=400000",
            "-DautoImplicit=false",
        ])
        .arg(format!("--incr-header-save={}", snapshot.display()))
        .arg("--stdin")
        .current_dir(&workspace)
        .env_clear()
        .env("LEAN_PATH", lean_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("could not start trusted Lean header-snapshot seed");
    seed.stdin
        .take()
        .unwrap()
        .write_all(b"import Mathlib\n")
        .unwrap();
    let seed_output = seed.wait_with_output().unwrap();
    assert!(
        seed_output.status.success(),
        "header-snapshot seed failed: {}{}",
        String::from_utf8_lossy(&seed_output.stdout),
        String::from_utf8_lossy(&seed_output.stderr)
    );
    let seed_ms = seed_start.elapsed().as_millis();
    let deps = PathBuf::from(format!("{}.deps", snapshot.display()));
    assert!(
        snapshot.is_file(),
        "Lean did not create an incremental snapshot"
    );
    assert!(
        deps.is_file(),
        "Lean did not create the snapshot dependency file"
    );

    // Mark both generated artifacts read-only and verify their hashes after use.
    fs::set_permissions(&snapshot, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&deps, fs::Permissions::from_mode(0o444)).unwrap();
    let snapshot_sha = hash_file(&snapshot);
    let deps_sha = hash_file(&deps);
    println!(
        "seed elapsed_ms={seed_ms} snapshot_bytes={} snapshot_sha256={} deps_bytes={} deps_sha256={} readonly=true",
        fs::metadata(&snapshot).unwrap().len(),
        snapshot_sha,
        fs::metadata(&deps).unwrap().len(),
        deps_sha,
    );

    // The wrapper has no caller-supplied snapshot argument. It is created here
    // from the trusted pinned Mathlib checkout and only execs the same Lean.
    let wrapper = snapshot_dir.path().join("lean-with-trusted-header");
    let wrapper_source = format!(
        "#!/bin/sh\nexec {} --incr-load={} \"$@\"\n",
        shell_quote(&lean),
        shell_quote(&snapshot),
    );
    fs::write(&wrapper, wrapper_source).unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o500)).unwrap();

    let plain = make_verifier(&lean, &lake, &workspace, baseline, &workspace_lock);
    let cached = make_verifier(&wrapper, &lake, &workspace, baseline, &workspace_lock);

    // Both sides run the same real environment preflight first. Its time is
    // excluded from the pair, and the existing LEAN_PATH cache is used equally.
    let stop = AtomicBool::new(false);
    assert_eq!(plain.check_environment(IMPORTS, &stop).unwrap(), "4.36.0");
    assert_eq!(cached.check_environment(IMPORTS, &stop).unwrap(), "4.36.0");

    let runs = env::var("PM57_EXPERIMENT_RUNS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(5)
        .clamp(1, 100);
    let cases = [
        (
            "valid",
            "import Mathlib\n\ntheorem pm57Prime : Nat.Prime 2 := Nat.prime_two\n",
            "theorem pm57Prime : Nat.Prime 2",
            ["Mathlib"],
            true,
            None,
        ),
        (
            "invalid",
            "import Mathlib\n\ntheorem false_proof : False := by trivial\n",
            "theorem false_proof : False",
            ["Mathlib"],
            false,
            Some(ExecutionClass::LeanDiag),
        ),
        (
            "mismatched-import",
            "import Init\n\ntheorem pm57MustNotSeeMathlib : True := by\n  have h : Nat.Prime 2 := Nat.prime_two\n  trivial\n",
            "theorem pm57MustNotSeeMathlib : True",
            ["Init"],
            false,
            Some(ExecutionClass::LeanDiag),
        ),
    ];

    for (label, source, signature, allowed, expected_ok, expected_class) in cases {
        let allowed_imports = allowed.iter().map(|name| (*name).to_owned()).collect();
        let signatures = [signature];
        let module = Module {
            source,
            signatures: &signatures,
            allowed_imports: &allowed_imports,
            target_module: None,
        };
        let mut plain_elapsed = Vec::new();
        let mut cached_elapsed = Vec::new();
        let mut plain_rss = Vec::new();
        let mut cached_rss = Vec::new();
        let mut paired_delta = Vec::new();
        for run in 1..=runs {
            let stop = AtomicBool::new(false);
            let (cold, warm) = if run % 2 == 1 {
                (plain.verify(&module, &stop), cached.verify(&module, &stop))
            } else {
                let warm = cached.verify(&module, &stop);
                let cold = plain.verify(&module, &stop);
                (cold, warm)
            };
            assert_eq!(cold.ok, expected_ok, "plain {label} verdict changed");
            assert_eq!(warm.ok, expected_ok, "cached {label} verdict changed");
            assert_eq!(
                cold.execution_class, expected_class,
                "plain {label} class changed"
            );
            assert_eq!(
                warm.execution_class, expected_class,
                "cached {label} class changed"
            );
            assert!(cold.guard_ok && warm.guard_ok, "guard failed for {label}");
            assert!(
                cold.compiler_checked && warm.compiler_checked,
                "compiler did not check {label}"
            );
            assert_eq!(
                cold.guard_ok, warm.guard_ok,
                "guard result differs for {label}"
            );
            assert_eq!(
                cold.compiler_checked, warm.compiler_checked,
                "compiler check differs for {label}"
            );
            assert_eq!(
                cold.diagnostic, warm.diagnostic,
                "diagnostic differs for {label}"
            );
            assert_eq!(
                cold.lean_error_digest, warm.lean_error_digest,
                "error digest differs for {label}"
            );
            let cold_ms = cold.elapsed.as_millis();
            let warm_ms = warm.elapsed.as_millis();
            let cold_kb = cold
                .peak_rss_kb
                .expect("plain subprocess RSS was not measured");
            let warm_kb = warm
                .peak_rss_kb
                .expect("cached subprocess RSS was not measured");
            plain_elapsed.push(cold_ms);
            cached_elapsed.push(warm_ms);
            paired_delta.push(cold_ms as i128 - warm_ms as i128);
            plain_rss.push(cold_kb);
            cached_rss.push(warm_kb);
            println!(
                "case={label} run={run} plain_ok={} cached_ok={} class={:?} exact_diagnostic=true plain_ms={cold_ms} cached_ms={warm_ms} plain_rss_kb={cold_kb} cached_rss_kb={warm_kb}",
                cold.ok,
                warm.ok,
                cold.execution_class,
            );
        }
        print_summary(&format!("{label}-plain"), &plain_elapsed, &plain_rss);
        print_summary(&format!("{label}-cached"), &cached_elapsed, &cached_rss);
        println!(
            "summary case={label} paired_saved_p50_ms={} paired_saved_p95_ms={} paired_saved_min_ms={} paired_saved_max_ms={}",
            median_i128(&paired_delta),
            percentile(&paired_delta, 0.95),
            paired_delta.iter().min().unwrap(),
            paired_delta.iter().max().unwrap(),
        );
    }

    assert_eq!(
        hash_file(&snapshot),
        snapshot_sha,
        "snapshot changed during reads"
    );
    assert_eq!(
        hash_file(&deps),
        deps_sha,
        "snapshot dependency file changed during reads"
    );
}
