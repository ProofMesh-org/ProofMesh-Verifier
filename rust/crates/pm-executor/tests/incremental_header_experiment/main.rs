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

include!("workspace.rs");
include!("statistics.rs");
include!("cases.rs");
include!("snapshot.rs");
