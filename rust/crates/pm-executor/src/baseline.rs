//! Workspace checks for a trusted, operator-provided Lean probe.
use crate::{probe::execute, LeanProbe, Limits, ProbeOutcome};
use pm_verifier_domain::ExecutionClass;
use sha2::{Digest, Sha256};
use std::{
    env, fs, io,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

/// Canonical fields of `AdmissionPolicy.baseline`. The caller supplies the
/// trusted pins, independently of the workspace contents.
#[derive(Debug, Clone, Copy)]
pub struct TrustedBaseline<'a> {
    pub lean_toolchain: &'a str,
    pub lake_manifest_sha256: &'a str,
    pub project_revision: &'a str,
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn version(toolchain: &str) -> Option<&str> {
    let value = toolchain.strip_prefix("leanprover/lean4:v")?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let release = if let Some((release, rc)) = value.split_once("-rc") {
        if !digits(rc) {
            return None;
        }
        release
    } else {
        value
    };
    let mut parts = release.split('.');
    (parts.by_ref().take(3).filter(|s| digits(s)).count() == 3 && parts.next().is_none())
        .then_some(value)
}

/// Follow the Python deployment's revision-source precedence. A workspace
/// may have no published revision. Absence is distinct from a mismatch.
fn published_revision(dir: &Path) -> Result<Option<String>, &'static str> {
    for name in ["PROOFMESH_PROJECT_REVISION", "PROOFMESH_IMAGE_REVISION"] {
        match env::var(name) {
            Ok(s) if !s.is_empty() => return Ok(Some(s)),
            Err(env::VarError::NotUnicode(_)) => return Err("invalid deployment project revision"),
            _ => (),
        }
    }
    match fs::read_to_string(dir.join(".proofmesh-revision")) {
        Ok(text) => Ok((!text.trim().is_empty()).then(|| text.trim().to_owned())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("could not read the published project revision"),
    }
}

impl TrustedBaseline<'_> {
    /// The trusted service must have a published revision before it advertises
    /// any specialized capacity. Standalone probes can still omit this marker.
    pub fn validate_deployed(&self, dir: &Path) -> Result<(), &'static str> {
        self.check_version(dir, true).map(|_| ())
    }

    /// Used exclusively by standalone `run_baseline_probe` where an absent
    /// `.proofmesh-revision` marker remains permitted.
    pub(crate) fn checked_version(&self, dir: &Path) -> Result<&str, &'static str> {
        self.check_version(dir, false)
    }

    /// Strict baseline check for deployed verifiers (`Verifier`, `overlay`,
    /// `certificate`): requires a matching published `.proofmesh-revision`.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn checked_deployed_version(&self, dir: &Path) -> Result<&str, &'static str> {
        self.check_version(dir, true)
    }

    fn check_version(&self, dir: &Path, require_revision: bool) -> Result<&str, &'static str> {
        let expected = version(self.lean_toolchain).ok_or("invalid verifier baseline")?;
        if !dir.is_absolute()
            || !lower_hex(self.lake_manifest_sha256, 64)
            || !lower_hex(self.project_revision, 40)
        {
            return Err("invalid verifier baseline");
        }
        const UNREADABLE: &str =
            "verifier project must expose lean-toolchain and lake-manifest.json";
        let pin = fs::read_to_string(dir.join("lean-toolchain")).map_err(|_| UNREADABLE)?;
        if pin.trim() != self.lean_toolchain {
            return Err("Lean toolchain does not match the pinned verifier baseline");
        }
        let mut manifest =
            fs::File::open(dir.join("lake-manifest.json")).map_err(|_| UNREADABLE)?;
        let mut hash = Sha256::new();
        io::copy(&mut manifest, &mut hash).map_err(|_| UNREADABLE)?;
        if format!("{:x}", hash.finalize()) != self.lake_manifest_sha256 {
            return Err("lake-manifest.json does not match the pinned verifier baseline");
        }
        match published_revision(dir)? {
            Some(revision) if revision != self.project_revision => {
                return Err("project revision does not match the pinned verifier baseline");
            }
            None if require_revision => return Err("missing deployed project revision"),
            _ => {}
        }
        Ok(expected)
    }
}

/// Check pins and run the existing trusted probe. The caller owns an immutable
/// (or read-locked) workspace through both checks and compiler execution.
pub fn run_baseline_probe(
    probe: &LeanProbe<'_>,
    baseline: &TrustedBaseline<'_>,
    limits: Limits,
    cancelled: &AtomicBool,
) -> ProbeOutcome {
    if cancelled.load(Ordering::Acquire) {
        return ProbeOutcome::Failed {
            class: ExecutionClass::Transport,
            diagnostic: "probe cancelled".into(),
        };
    }
    match baseline.checked_version(probe.directory) {
        Ok(version) => execute(probe, limits, cancelled, Some(version)),
        Err(message) => ProbeOutcome::Failed {
            class: ExecutionClass::EnvFault,
            diagnostic: message.into(),
        },
    }
}
