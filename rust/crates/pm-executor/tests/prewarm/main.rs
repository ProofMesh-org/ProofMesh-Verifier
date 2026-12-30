//! Cross-platform integration tests for `pm_executor::prewarm`
//! (`ProofMesh-Verifier#57` Plan C controlled prototype).

use pm_executor::prewarm::protocol::{
    encode_verify_request, parse_ready_banner, parse_verify_response, validate_ready_banner,
    BaselinePin, ReadyBanner, ResponseStatus, VerifyRequest, VerifyResponse,
};
use pm_executor::prewarm::supervisor::{PrewarmSession, SessionError, SessionFactory, SpawnSpec};
use pm_executor::prewarm::{strip_exact_prewarm_imports, PrewarmConfig, PrewarmPool};
use pm_executor::verification::{Module, Verifier};
use pm_executor::{Limits, SandboxPolicy, TrustedBaseline, UNLIMITED_ADDRESS_SPACE};
use pm_verifier_domain::ExecutionClass;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
mod linux;
mod pool;
mod verification;

struct WorkspaceFixture {
    dir: PathBuf,
    manifest_sha: String,
    revision: String,
    lock_path: PathBuf,
    lean_bin: PathBuf,
}

impl WorkspaceFixture {
    fn create(tag: &str) -> Self {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "pm-prewarm-test-{tag}-{}-{seq}",
            std::process::id(),
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let manifest_bytes = b"{\"version\":7,\"packages\":[]}\n";
        let manifest_sha = format!("{:x}", Sha256::digest(manifest_bytes));
        let revision = "a".repeat(40);
        fs::write(base.join("lean-toolchain"), "leanprover/lean4:v4.36.0\n").unwrap();
        fs::write(base.join("lake-manifest.json"), manifest_bytes).unwrap();
        fs::write(base.join(".proofmesh-revision"), format!("{revision}\n")).unwrap();
        let lock_path = base.join(".workspace.lock");
        let lean_bin = base.join("fake-lean");
        Self {
            dir: base,
            manifest_sha,
            revision,
            lock_path,
            lean_bin,
        }
    }

    fn verifier(&self) -> Verifier<'_> {
        Verifier {
            lean: &self.lean_bin,
            lake: None,
            directory: &self.dir,
            baseline: TrustedBaseline {
                lean_toolchain: "leanprover/lean4:v4.36.0",
                lake_manifest_sha256: &self.manifest_sha,
                project_revision: &self.revision,
            },
            memory_mb: 8192,
            threads: 1,
            limits: Limits {
                timeout: Duration::from_secs(30),
                output_bytes: 65_536,
                address_space_bytes: UNLIMITED_ADDRESS_SPACE,
            },
            workspace_lock: &self.lock_path,
            sandbox: SandboxPolicy::Direct {
                readonly_stdin: true,
            },
        }
    }

    fn ready_banner(&self, parent_pid: u32, parent_threads: u32) -> ReadyBanner {
        ReadyBanner {
            lean_version: "4.36.0".into(),
            lean_toolchain: "leanprover/lean4:v4.36.0".into(),
            lake_manifest_sha256: self.manifest_sha.clone(),
            project_revision: self.revision.clone(),
            prewarm_imports: vec!["Mathlib".into()],
            parent_pid,
            parent_threads,
        }
    }
}

impl Drop for WorkspaceFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

type MockReply = Result<VerifyResponse, SessionError>;

struct ScriptedSession {
    banner: ReadyBanner,
    replies: Arc<Mutex<VecDeque<MockReply>>>,
    seen_sources: Arc<Mutex<Vec<String>>>,
    terminated: Arc<AtomicUsize>,
}

impl PrewarmSession for ScriptedSession {
    fn ready_banner(&self) -> &ReadyBanner {
        &self.banner
    }

    fn execute(
        &mut self,
        req: &VerifyRequest,
        _deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<VerifyResponse, SessionError> {
        if cancelled.load(Ordering::Acquire) {
            return Err(SessionError::Cancelled);
        }
        self.seen_sources.lock().unwrap().push(req.source.clone());
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(SessionError::Broken("no scripted reply left".into())));
        reply.map(|mut r| {
            if r.request_id == 0 {
                r.request_id = req.request_id;
            }
            r
        })
    }

    fn terminate(&mut self) {
        self.terminated.fetch_add(1, Ordering::SeqCst);
    }
}

struct ScriptedFactory {
    banners: Mutex<VecDeque<Result<ReadyBanner, SessionError>>>,
    replies: Arc<Mutex<VecDeque<MockReply>>>,
    seen_sources: Arc<Mutex<Vec<String>>>,
    spawns: Arc<AtomicUsize>,
    terminated: Arc<AtomicUsize>,
}

impl SessionFactory for ScriptedFactory {
    fn spawn(
        &self,
        _spec: &SpawnSpec<'_>,
        cancelled: &AtomicBool,
    ) -> Result<Box<dyn PrewarmSession>, SessionError> {
        if cancelled.load(Ordering::Acquire) {
            return Err(SessionError::Cancelled);
        }
        self.spawns.fetch_add(1, Ordering::SeqCst);
        let banner = self
            .banners
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(SessionError::Broken("no scripted banner".into())))?;
        Ok(Box::new(ScriptedSession {
            banner,
            replies: Arc::clone(&self.replies),
            seen_sources: Arc::clone(&self.seen_sources),
            terminated: Arc::clone(&self.terminated),
        }))
    }
}

fn abs_supervisor_path() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\opt\proofmesh\pm-lean-prewarm")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/opt/proofmesh/pm-lean-prewarm")
    }
}

fn base_config(fallback_to_cold: bool, max_requests_per_parent: u64) -> PrewarmConfig {
    PrewarmConfig {
        supervisor_bin: abs_supervisor_path(),
        prewarm_imports: vec!["Mathlib".into()],
        startup_timeout: Duration::from_secs(10),
        max_requests_per_parent,
        fallback_to_cold,
    }
}

// Keep test entry points at the crate root to preserve their libtest names.
#[test]
fn eligibility_matches_exact_imports_and_preserves_line_numbers() {
    let prewarm = vec!["Mathlib".to_owned()];

    // Exact match: import line becomes blank line, preserving line count.
    let ok_src = "import Mathlib\n\ntheorem demo : 1 + 1 = 2 := by decide\n";
    let stripped = strip_exact_prewarm_imports(ok_src, &prewarm).expect("should be eligible");
    assert_eq!(stripped, "\n\ntheorem demo : 1 + 1 = 2 := by decide\n");
    assert_eq!(stripped.lines().count(), ok_src.lines().count());

    // Non-Mathlib file MUST NOT run in a Mathlib-prewarmed parent.
    let init_only = "import Init\ntheorem demo : True := trivial\n";
    assert!(strip_exact_prewarm_imports(init_only, &prewarm).is_none());

    // Extra imports beyond prewarm set fall back cleanly to cold execution.
    let extra = "import Mathlib\nimport Project.Extra\ntheorem demo : True := trivial\n";
    assert!(strip_exact_prewarm_imports(extra, &prewarm).is_none());

    // Comment/lexer tricks on the import line fail closed to cold execution.
    let tricky = "import Mathlib /- comment -/\ntheorem demo : True := trivial\n";
    assert!(strip_exact_prewarm_imports(tricky, &prewarm).is_none());
}

#[test]
fn protocol_roundtrip_and_handshake_gates() {
    let req = VerifyRequest {
        request_id: 7,
        source: "theorem demo : True := trivial\n".into(),
        memory_mb: 8192,
        threads: 1,
        timeout_ms: 30_000,
        output_bytes: 65_536,
        readonly_stdin: true,
    };
    let encoded = encode_verify_request(&req);
    assert!(encoded.ends_with('\n'));
    assert!(encoded.contains("\"request_id\":7"));
    assert!(encoded.contains("\"schema\":1"));

    let pin = BaselinePin {
        expected_lean_version: "4.36.0".into(),
        lean_toolchain: "leanprover/lean4:v4.36.0".into(),
        lake_manifest_sha256: "b".repeat(64),
        project_revision: "c".repeat(40),
        prewarm_imports: vec!["Mathlib".into()],
    };
    let ready_json = format!(
        r#"{{"schema":1,"type":"ready","lean_version":"4.36.0","lean_toolchain":"leanprover/lean4:v4.36.0","lake_manifest_sha256":"{}","project_revision":"{}","prewarm_imports":["Mathlib"],"parent_pid":4242,"parent_threads":1}}"#,
        pin.lake_manifest_sha256, pin.project_revision
    );
    let banner = parse_ready_banner(&ready_json).unwrap();
    validate_ready_banner(&banner, &pin).unwrap();

    // Gate 1: multi-threaded warmup parent MUST be rejected before fork().
    let mut bad_threads = banner.clone();
    bad_threads.parent_threads = 4;
    assert!(validate_ready_banner(&bad_threads, &pin).is_err());

    // Gate 5: version / manifest / revision drift MUST be rejected.
    let mut bad_ver = banner.clone();
    bad_ver.lean_version = "4.35.0".into();
    assert!(validate_ready_banner(&bad_ver, &pin).is_err());

    let resp_json = r#"{"schema":1,"type":"result","request_id":7,"status":"exited","exit_code":0,"signal":null,"diagnostic":"'demo' depends on axioms: [propext]\nProofMeshSelfcheckLean:4.36.0\n","elapsed_ms":164,"peak_rss_kb":77414,"child_isolated":true}"#;
    let resp = parse_verify_response(resp_json).unwrap();
    assert_eq!(resp.status, ResponseStatus::Exited);
    assert_eq!(resp.peak_rss_kb, Some(77_414));
    assert!(resp.child_isolated);
}

#[test]
fn verify_with_prewarm_enforces_audit_parity_oom_and_template_checks() {
    verification::check_audit_and_template_parity();
}

#[test]
fn supervisor_anomalies_destroy_and_rebuild_parent_and_recycle_at_limit() {
    pool::check_parent_recovery_and_recycling();
}

#[test]
fn config_validation_rejects_relative_paths_and_invalid_imports() {
    assert!(PrewarmPool::new(PrewarmConfig {
        supervisor_bin: PathBuf::from("relative/pm-lean-prewarm"),
        prewarm_imports: vec!["Mathlib".into()],
        startup_timeout: Duration::from_secs(10),
        max_requests_per_parent: 100,
        fallback_to_cold: true,
    })
    .is_err());

    assert!(PrewarmPool::new(PrewarmConfig {
        supervisor_bin: abs_supervisor_path(),
        prewarm_imports: vec![],
        startup_timeout: Duration::from_secs(10),
        max_requests_per_parent: 100,
        fallback_to_cold: true,
    })
    .is_err());

    assert!(PrewarmPool::new(PrewarmConfig {
        supervisor_bin: abs_supervisor_path(),
        prewarm_imports: vec!["Mathlib; rm -rf /".into()],
        startup_timeout: Duration::from_secs(10),
        max_requests_per_parent: 100,
        fallback_to_cold: true,
    })
    .is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_process_supervisor_enforces_hardening_env_and_ipc_roundtrip() {
    linux::check_hardening_and_ipc();
}

#[test]
fn bubblewrap_policy_bypasses_prewarm_and_never_spawns_supervisor() {
    verification::check_bubblewrap_bypass();
}

#[test]
fn protocol_timed_out_and_cancelled_responses_recycle_parent() {
    pool::check_timeout_and_cancellation_recycling();
}

#[test]
fn queued_caller_respects_deadline_and_cancellation_while_pool_is_busy() {
    pool::check_queued_caller_limits();
}

#[cfg(target_os = "linux")]
#[test]
fn linux_hung_supervisor_blocking_write_respects_deadline_and_cleans_up() {
    linux::check_blocked_write_deadline();
}

#[cfg(target_os = "linux")]
#[test]
fn linux_startup_timeout_falls_back_to_cold_with_remaining_budget() {
    linux::check_startup_timeout_fallback();
}
