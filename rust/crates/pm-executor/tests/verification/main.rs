#![cfg(target_os = "linux")]
use pm_executor::{
    verification::{Module, Verifier},
    Limits, ProbeOutcome, TrustedBaseline,
};
use pm_verifier_domain::ExecutionClass::*;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Barrier,
    },
    thread,
    time::{Duration, Instant},
};
const FIXTURE_REVISION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PIN: &str = "leanprover/lean4:v4.36.0";
const GOOD: &str = "theorem one : True := by trivial\ntheorem two : True := one";
const SIG: &[&str] = &["theorem one : True", "theorem two : True"];
fn verifier<'a>(directory: &'a Path, lean: &'a Path, lock: &'a Path, sha: &'a str) -> Verifier<'a> {
    Verifier {
        directory,
        lean,
        lake: None,
        workspace_lock: lock,
        baseline: TrustedBaseline {
            lean_toolchain: PIN,
            lake_manifest_sha256: sha,
            project_revision: FIXTURE_REVISION,
        },
        limits: Limits {
            timeout: Duration::from_secs(20),
            output_bytes: 65536,
            address_space_bytes: 16 << 30,
        },
        memory_mb: 512,
        threads: 1,
        sandbox: Default::default(),
    }
}

// Keep the existing test names by sharing this module across files.
include!("workspace_lifecycle.rs");
include!("real_compilers.rs");
include!("guards_and_verdicts.rs");
include!("lean_path_cache.rs");
include!("thread_budget.rs");
