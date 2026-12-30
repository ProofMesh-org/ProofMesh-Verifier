//! Feature-flagged prewarmed read-only Mathlib executor backend
//! (`ProofMesh-Verifier#57` Plan C controlled prototype).
//!
//! Security & soundness invariants:
//! - Opt-in only: callers must explicitly pass a `PrewarmPool` (default
//!   `Verifier::verify` / `Verifier::verify_template` remain unchanged cold
//!   `lean --stdin` paths).
//! - Import soundness: a module is eligible for a prewarmed parent ONLY when
//!   its header import set matches `config.prewarm_imports` exactly and every
//!   import line is a clean, uncommented single-line `import <mod>` statement.
//!   Non-matching files (e.g. `import Init` only, or extra project imports)
//!   route directly to cold `lean --stdin` so extra libraries are never
//!   silently exposed.
//! - Line-number preservation: preloaded `import` lines are replaced with empty
//!   lines rather than removed so `<stdin>:L:C` diagnostics match cold Lean.
//! - Verdict parity: frozen bindings, `#print axioms`, template sentinel,
//!   version marker verification, `sorry` detection, and OOM/signal failure
//!   classification reuse the exact `probe.rs` logic.
//! - Sandbox policy parity: until PR 2 implements verifiable Bubblewrap /
//!   namespace isolation inside the supervisor, only `SandboxPolicy::Direct`
//!   routes through prewarm; `SandboxPolicy::Bubblewrap` stays on the full
//!   cold `bwrap` path so isolation is never downgraded.
//! - Isolation & self-healing: supervisor runs in its own single-threaded
//!   process group (`LEAN_NUM_THREADS=0`, `parent_threads == 1` verified on
//!   handshake); any baseline mismatch, crash, missing `child_isolated`
//!   attestation, protocol anomaly, timeout, or cancellation kills the parent
//!   and rebuilds cleanly.

mod dispatch;
mod imports;
pub mod protocol;
mod response;
pub mod supervisor;

use crate::probe::{self, valid_declaration};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use supervisor::{PoolRuntime, ProcessSessionFactory, SessionFactory};

pub use imports::strip_exact_prewarm_imports;
pub(crate) use response::evaluate_prewarm_response;
pub use supervisor::PrewarmStats;

pub const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_MAX_REQUESTS_PER_PARENT: u64 = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrewarmConfig {
    /// Absolute path to the dedicated single-threaded prewarm supervisor binary.
    pub supervisor_bin: PathBuf,
    /// Canonical module imports preloaded by the warmup parent (e.g. `["Mathlib"]`).
    pub prewarm_imports: Vec<String>,
    /// Maximum time allowed for the parent to load `prewarm_imports` and emit `ready`.
    pub startup_timeout: Duration,
    /// Recycle the warmup parent cleanly after this many requests (`0` = unlimited).
    pub max_requests_per_parent: u64,
    /// When `true` (recommended during controlled rollout), supervisor startup
    /// failures, crashes, or protocol anomalies transparently fall back to cold
    /// `lean --stdin` instead of failing the job as `EnvFault`.
    pub fallback_to_cold: bool,
}

impl PrewarmConfig {
    pub fn normalized(mut self) -> Result<Self, &'static str> {
        if !self.supervisor_bin.is_absolute() {
            return Err("prewarm supervisor_bin must be an absolute path");
        }
        if self.prewarm_imports.is_empty() || self.prewarm_imports.len() > 64 {
            return Err("prewarm_imports must contain 1..=64 valid module names");
        }
        if self
            .prewarm_imports
            .iter()
            .any(|name| name.is_empty() || !name.is_ascii() || !valid_declaration(name))
        {
            return Err("prewarm_imports contains an invalid module name");
        }
        self.prewarm_imports.sort();
        self.prewarm_imports.dedup();
        if self.startup_timeout.is_zero() {
            return Err("prewarm startup_timeout must be positive");
        }
        Ok(self)
    }
}

#[derive(Clone)]
pub struct PrewarmPool {
    runtime: Arc<PoolRuntime>,
}

impl PrewarmPool {
    pub fn new(config: PrewarmConfig) -> Result<Self, &'static str> {
        let normalized = config.normalized()?;
        Ok(Self {
            runtime: Arc::new(PoolRuntime::new(
                normalized,
                Box::new(ProcessSessionFactory),
            )),
        })
    }

    /// Construct a pool with a custom `SessionFactory` (for deterministic
    /// cross-platform testing of protocol, crash recovery, and verdict parity).
    pub fn with_factory(
        config: PrewarmConfig,
        factory: Box<dyn SessionFactory>,
    ) -> Result<Self, &'static str> {
        let normalized = config.normalized()?;
        Ok(Self {
            runtime: Arc::new(PoolRuntime::new(normalized, factory)),
        })
    }

    pub fn config(&self) -> &PrewarmConfig {
        self.runtime.config()
    }

    pub fn stats(&self) -> PrewarmStats {
        self.runtime.stats()
    }

    pub fn shutdown(&self) {
        self.runtime.shutdown();
    }
}

#[allow(dead_code)]
fn _assert_probe_imports() {
    let _ = probe::valid_declaration("Mathlib");
}
