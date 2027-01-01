#![cfg(target_os = "linux")]

use pm_executor::{
    verification::{Module, Verifier},
    Limits, SandboxPolicy, TrustedBaseline,
};
use pm_verifier_domain::ExecutionClass;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env, fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

// Keep two parents alive while the compiler runs. This exercises the actual
// process tree and /proc without requiring user namespaces on CI.
const LAUNCHER: &str = r#"#!/bin/sh
set -eu
while [ "$1" != -- ]; do
    if [ "$1" = --chdir ]; then cd "$2"; fi
    if [ "$1" = --setenv ] && [ "$2" = LEAN_NUM_THREADS ]; then
        export LEAN_NUM_THREADS="$3"
    fi
    shift
done
shift
if [ -f helper-only ]; then "$1" --version; exit 2; fi
case "$(/bin/cat mode)" in
    retry-first|retry-second)
        # A 96 MiB helper under the same launcher must not set the probe peak.
        "$1" --version >/dev/null
        printf '%s\n' "$LEAN_NUM_THREADS" >> retry-calls
        ;;
esac
/bin/sh -c '"$@"; exit $?' relay "$@"
exit $?
"#;

#[test]
fn verifier_reports_the_compiler_peak_on_exit_timeout_and_cancellation() {
    let real = env::var_os("PM_EXECUTOR_TEST_BWRAP").map(Into::into);
    // Bubblewrap replaces /dev (including /dev/shm). A fixture under /tmp
    // is explicitly bound back into the sandbox by the normal launch path.
    let tmp = if real.is_some() && env::temp_dir().starts_with("/dev") {
        tempfile::tempdir_in("/tmp")
    } else {
        tempfile::tempdir()
    }
    .unwrap();
    let dir = tmp.path();
    let lean = dir.join("lean");
    // A shebang would identify the interpreter as /proc/<pid>/exe.
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/lean_peak/compiler.rs");
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    assert!(Command::new(rustc)
        .arg(fixture)
        .arg("-o")
        .arg(&lean)
        .status()
        .unwrap()
        .success());
    let launcher = dir.join("launcher");
    fs::write(&launcher, LAUNCHER).unwrap();
    fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();

    let pin = "leanprover/lean4:v4.36.0";
    let revision = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    fs::write(dir.join("lean-toolchain"), pin).unwrap();
    fs::write(dir.join(".proofmesh-revision"), revision).unwrap();
    fs::write(dir.join("lake-manifest.json"), "{}").unwrap();
    let mut verifier = Verifier {
        directory: dir,
        lean: &lean,
        lake: Some(&lean),
        workspace_lock: &dir.join("workspace.lock"),
        baseline: TrustedBaseline {
            lean_toolchain: pin,
            lake_manifest_sha256: &format!("{:x}", Sha256::digest(b"{}")),
            project_revision: revision,
        },
        limits: Limits {
            timeout: Duration::from_secs(5),
            output_bytes: 65536,
            address_space_bytes: 512 << 20,
        },
        memory_mb: 512,
        threads: 1,
        sandbox: SandboxPolicy::Direct {
            readonly_stdin: true,
        },
    };
    let module = Module {
        source: "theorem goal : True := by trivial\n",
        signatures: &["theorem goal : True"],
        allowed_imports: &BTreeSet::new(),
        target_module: None,
    };
    let stop = AtomicBool::new(false);
    let mode = dir.join("mode");

    // Both the Lake path lookup and the fallback --version use 96 MiB.
    fs::write(&mode, "error").unwrap();
    let error = verifier.verify(&module, &stop);
    assert_eq!(
        error.execution_class,
        Some(ExecutionClass::LeanDiag),
        "{error:?}"
    );
    let mut peaks = vec![("direct", "with helpers", error.peak_rss_kb)];

    // An uncacheable workspace makes even Direct launch "lake env lean".
    // The wrapper is killed along with the compiler on timeout.
    let lake = dir.join("lake");
    fs::write(
        &lake,
        "#!/bin/sh\n[ \"$1\" = env ] || exit 1\nshift\n\"$@\"\nexit $?\n",
    )
    .unwrap();
    fs::set_permissions(&lake, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(dir.join("lakefile.toml")).unwrap();
    verifier.lake = Some(&lake);
    fs::write(&mode, "hold").unwrap();
    verifier.limits.timeout = Duration::from_millis(1500);
    let fallback = verifier.verify(&module, &stop);
    assert!(fallback.timed_out, "{fallback:?}");
    peaks.push(("direct", "lake timeout", fallback.peak_rss_kb));
    verifier.limits.timeout = Duration::from_secs(5);
    verifier.lake = None;

    // Opt in to the identical success and timeout checks with real bwrap.
    for (name, bin) in [("bwrap", real), ("nested", Some(launcher))] {
        let Some(bwrap_bin) = bin else { continue };
        verifier.sandbox = SandboxPolicy::Bubblewrap {
            bwrap_bin,
            readonly_stdin: true,
        };
        fs::write(&mode, "success").unwrap();
        let success = verifier.verify(&module, &stop);
        assert!(success.ok, "{success:?}");
        peaks.push((name, "success", success.peak_rss_kb));

        fs::write(&mode, "hold").unwrap();
        verifier.limits.timeout = Duration::from_millis(1500);
        let timeout = verifier.verify(&module, &stop);
        assert!(timeout.timed_out, "{timeout:?}");
        peaks.push((name, "timeout", timeout.peak_rss_kb));
        verifier.limits.timeout = Duration::from_secs(5);

        // Make each attempt the larger one in turn. Only the simulated
        // launcher may write a trace in the otherwise read-only workspace.
        verifier.threads = 4;
        let calls = dir.join("retry-calls");
        for (mode_name, expected) in [
            ("retry-first", 60 * 1024..80 * 1024),
            ("retry-second", 44 * 1024..60 * 1024),
        ] {
            fs::write(&mode, mode_name).unwrap();
            if name == "nested" {
                fs::write(&calls, "").unwrap();
            }
            let retry = verifier.verify(&module, &stop);
            assert!(
                retry.ok && retry.compiler_checked,
                "{name} {mode_name}: {retry:?}"
            );
            if name == "nested" {
                assert_eq!(fs::read_to_string(&calls).unwrap(), "4\n1\n", "{mode_name}");
            }
            let kb = retry
                .peak_rss_kb
                .expect("missing compiler peak after retry");
            eprintln!("retry peak {name} {mode_name} {kb} KiB");
            assert!(expected.contains(&kb), "{name} {mode_name}: {kb} KiB");
        }
        verifier.threads = 1;
    }

    // The simulated launcher runs last and can write a readiness signal.
    fs::write(&mode, "cancel").unwrap();
    let cancelled = thread::scope(|scope| {
        scope.spawn(|| {
            let ready = dir.join("ready");
            let start = Instant::now();
            while !ready.exists() {
                assert!(start.elapsed() < Duration::from_secs(4));
                thread::sleep(Duration::from_millis(10));
            }
            stop.store(true, Ordering::Release);
        });
        verifier.verify(&module, &stop)
    });
    assert!(cancelled.diagnostic.contains("cancelled"), "{cancelled:?}");
    peaks.push(("nested", "cancelled", cancelled.peak_rss_kb));
    stop.store(false, Ordering::Release);

    fs::write(&mode, "overflow").unwrap();
    let overflow = verifier.verify(&module, &stop);
    assert_eq!(
        overflow.execution_class,
        Some(ExecutionClass::ResourceLimit),
        "{overflow:?}"
    );
    peaks.push(("nested", "output limit", overflow.peak_rss_kb));

    fs::write(&mode, "exec").unwrap();
    let replaced = verifier.verify(&module, &stop);
    assert_eq!(replaced.peak_rss_kb, None, "launcher is not the compiler");

    fs::write(dir.join("helper-only"), "").unwrap();
    let missing = verifier.verify(&module, &stop);
    assert!(!missing.ok, "{missing:?}");
    eprintln!(
        "peaks in KiB {peaks:?}, helper only {:?}",
        missing.peak_rss_kb
    );
    assert_eq!(missing.peak_rss_kb, None);

    // Allow process overhead and the kernel's page accounting granularity.
    let in_range = |kb| (60 * 1024..80 * 1024).contains(&kb);
    assert!(peaks.iter().all(|(_, _, peak)| peak.is_some_and(in_range)));
}
