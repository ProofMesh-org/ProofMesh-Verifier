use super::*;

pub(super) fn check_hardening_and_ipc() {
    use std::os::unix::fs::PermissionsExt;

    let fx = WorkspaceFixture::create("linux-proc");
    let sup_script = fx.dir.join("mock-prewarm-supervisor.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
if [ "${{LEAN_NUM_THREADS:-}}" != "0" ]; then
  echo "BAD_LEAN_NUM_THREADS" >&2
  exit 91
fi
if [ -r /proc/self/status ]; then
  nnp=""
  while IFS= read -r l; do
    case "$l" in NoNewPrivs:*) nnp="$l" ;; esac
  done < /proc/self/status
  case "$nnp" in *1) ;; *) exit 92 ;; esac
fi
if [ "$(ulimit -c)" != "0" ]; then
  exit 93
fi
printf '{{"schema":1,"type":"ready","lean_version":"4.36.0","lean_toolchain":"leanprover/lean4:v4.36.0","lake_manifest_sha256":"{}","project_revision":"{}","prewarm_imports":["Mathlib"],"parent_pid":%s,"parent_threads":1}}\n' "$$"
while IFS= read -r line; do
  rest="${{line#*\"request_id\":}}"
  req_id="${{rest%%[!0-9]*}}"
  printf '{{"schema":1,"type":"result","request_id":%s,"status":"exited","exit_code":0,"signal":null,"diagnostic":"'\''demo'\'' depends on axioms: [propext]\\nProofMeshSelfcheckLean:4.36.0\\n","elapsed_ms":12,"peak_rss_kb":77000,"child_isolated":true}}\n' "$req_id"
done
"#,
        fx.manifest_sha, fx.revision
    );
    fs::write(&sup_script, script).unwrap();
    let mut perms = fs::metadata(&sup_script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&sup_script, perms).unwrap();

    let pool = PrewarmPool::new(PrewarmConfig {
        supervisor_bin: sup_script,
        prewarm_imports: vec!["Mathlib".into()],
        startup_timeout: Duration::from_secs(10),
        max_requests_per_parent: 10,
        fallback_to_cold: false,
    })
    .unwrap();
    let verifier = fx.verifier();
    let allowed = BTreeSet::from(["Mathlib".to_owned()]);
    let stop = AtomicBool::new(false);
    let module = Module {
        source: "import Mathlib\ntheorem demo : 1 + 1 = 2 := by decide\n",
        signatures: &["theorem demo : 1 + 1 = 2"],
        allowed_imports: &allowed,
        target_module: None,
    };

    let v = verifier.verify_with_prewarm(&module, &pool, &stop);
    assert!(v.ok && v.guard_ok && v.compiler_checked, "{v:?}");
    assert_eq!(v.peak_rss_kb, Some(77_000));
    assert_eq!(pool.stats().requests_served, 1);
    pool.shutdown();
}

pub(super) fn check_blocked_write_deadline() {
    use std::os::unix::fs::PermissionsExt;

    let fx = WorkspaceFixture::create("linux-hung-write");
    let sup_script = fx.dir.join("hung-write-supervisor.sh");
    // Emits valid `ready`, then sleeps without ever reading stdin so a >128 KiB
    // request overflows the 64 KiB Linux pipe buffer and would block forever
    // unless `stdin` is non-blocking and bounded by `deadline`.
    let script = format!(
        r#"#!/bin/sh
set -eu
printf '{{"schema":1,"type":"ready","lean_version":"4.36.0","lean_toolchain":"leanprover/lean4:v4.36.0","lake_manifest_sha256":"{}","project_revision":"{}","prewarm_imports":["Mathlib"],"parent_pid":%s,"parent_threads":1}}\n' "$$"
if [ -x /bin/sleep ]; then exec /bin/sleep 30; else exec /usr/bin/sleep 30; fi
"#,
        fx.manifest_sha, fx.revision
    );
    fs::write(&sup_script, script).unwrap();
    let mut perms = fs::metadata(&sup_script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&sup_script, perms).unwrap();

    let pool = PrewarmPool::new(PrewarmConfig {
        supervisor_bin: sup_script,
        prewarm_imports: vec!["Mathlib".into()],
        startup_timeout: Duration::from_secs(5),
        max_requests_per_parent: 10,
        fallback_to_cold: false,
    })
    .unwrap();
    let mut verifier = fx.verifier();
    verifier.limits.timeout = Duration::from_millis(300);

    // >200 KiB valid Lean source (exceeds 64 KiB Linux pipe capacity).
    let mut big_src = String::from("import Mathlib\n");
    for _ in 0..2500 {
        big_src.push_str(
            "-- padding line to overflow linux stdin pipe buffer without touching proof body\n",
        );
    }
    big_src.push_str("theorem demo : 1 + 1 = 2 := by decide\n");

    let allowed = BTreeSet::from(["Mathlib".to_owned()]);
    let stop = AtomicBool::new(false);
    let module = Module {
        source: &big_src,
        signatures: &["theorem demo : 1 + 1 = 2"],
        allowed_imports: &allowed,
        target_module: None,
    };

    let started = Instant::now();
    let verdict = verifier.verify_with_prewarm(&module, &pool, &stop);
    let elapsed = started.elapsed();
    assert_eq!(
        verdict.execution_class,
        Some(ExecutionClass::ResourceLimit),
        "expected ResourceLimit on hung stdin write, got: {verdict:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "blocking write ignored deadline (elapsed {elapsed:?})"
    );
    assert_eq!(pool.stats().parent_restarts, 1);
    assert_eq!(pool.stats().parent_pid, None);
}

pub(super) fn check_startup_timeout_fallback() {
    use std::os::unix::fs::PermissionsExt;

    let fx = WorkspaceFixture::create("linux-startup-fallback");
    let sup_script = fx.dir.join("slow-startup-supervisor.sh");
    fs::write(
        &sup_script,
        "#!/bin/sh\nif [ -x /bin/sleep ]; then exec /bin/sleep 30; else exec /usr/bin/sleep 30; fi\n",
    )
    .unwrap();
    let mut sp = fs::metadata(&sup_script).unwrap().permissions();
    sp.set_mode(0o755);
    fs::set_permissions(&sup_script, sp).unwrap();

    // Fast fake cold `lean --stdin` that passes immediately.
    fs::write(
        &fx.lean_bin,
        "#!/bin/sh\nprintf \"'demo' depends on axioms: [propext]\\nProofMeshSelfcheckLean:4.36.0\\n\"\n",
    )
    .unwrap();
    let mut lp = fs::metadata(&fx.lean_bin).unwrap().permissions();
    lp.set_mode(0o755);
    fs::set_permissions(&fx.lean_bin, lp).unwrap();

    let allowed = BTreeSet::from(["Mathlib".to_owned()]);
    let stop = AtomicBool::new(false);
    let module = Module {
        source: "import Mathlib\ntheorem demo : 1 + 1 = 2 := by decide\n",
        signatures: &["theorem demo : 1 + 1 = 2"],
        allowed_imports: &allowed,
        target_module: None,
    };

    // Case A: startup_timeout (150ms) < job timeout (5s) -> falls back cleanly to cold lean.
    let pool_a = PrewarmPool::new(PrewarmConfig {
        supervisor_bin: sup_script.clone(),
        prewarm_imports: vec!["Mathlib".into()],
        startup_timeout: Duration::from_millis(150),
        max_requests_per_parent: 10,
        fallback_to_cold: true,
    })
    .unwrap();
    let mut v_a = fx.verifier();
    v_a.limits.timeout = Duration::from_secs(5);
    let out_a = v_a.verify_with_prewarm(&module, &pool_a, &stop);
    assert!(
        out_a.ok && out_a.compiler_checked,
        "expected cold fallback success: {out_a:?}"
    );
    assert_eq!(pool_a.stats().cold_fallbacks, 1);

    // Case B: job timeout (150ms) < startup_timeout (5s) -> overall deadline expires
    // as ResourceLimit without running a second full timeout in cold fallback.
    let pool_b = PrewarmPool::new(PrewarmConfig {
        supervisor_bin: sup_script,
        prewarm_imports: vec!["Mathlib".into()],
        startup_timeout: Duration::from_secs(5),
        max_requests_per_parent: 10,
        fallback_to_cold: true,
    })
    .unwrap();
    let mut v_b = fx.verifier();
    v_b.limits.timeout = Duration::from_millis(150);
    let started = Instant::now();
    let out_b = v_b.verify_with_prewarm(&module, &pool_b, &stop);
    assert_eq!(
        out_b.execution_class,
        Some(ExecutionClass::ResourceLimit),
        "expected ResourceLimit when job deadline expires during startup: {out_b:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "startup timeout exceeded job deadline: {:?}",
        started.elapsed()
    );
}
