//! Linux private overlay cache for independently authorized, pinned manifests.
//! The caller supplies the measured local inventory and owns process isolation.
use crate::verification::Verifier;
use pm_verifier_domain::ExecutionClass::{self, EnvFault};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

mod budget;
mod build;
mod manifest;

pub(crate) use budget::Budget;
pub use build::prepare;

type Result<T> = std::result::Result<T, ExecutionClass>;
fn hash(input: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(input))
}

fn private(dir: &Path) -> bool {
    // SAFETY: getuid reads the caller's real user ID and takes no arguments.
    let uid = unsafe { libc::getuid() };
    dir.is_absolute()
        && dir.canonicalize().as_deref().ok() == Some(dir)
        && dir
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && m.uid() == uid && m.mode() & 0o077 == 0)
}

fn runtime(v: &Verifier<'_>) -> Option<String> {
    Some(hash(
        json!([
            std::env::consts::ARCH,
            v.directory.to_str()?,
            v.lean.to_str()?,
            v.lake?.to_str()?,
            v.baseline.lean_toolchain,
            v.baseline.lake_manifest_sha256,
            v.baseline.project_revision
        ])
        .to_string(),
    ))
}

pub struct Inventory<'a> {
    pub mathlib_rev: Option<&'a str>,
    pub measured_builds: &'a BTreeSet<String>,
    pub required_builds: &'a BTreeSet<String>,
}

struct Artifact {
    directory: PathBuf,
    relative: PathBuf,
    digest: String,
}
impl Artifact {
    fn valid(&self) -> bool {
        let path = self.directory.join(&self.relative);
        if path.canonicalize().as_ref().ok() != Some(&path)
            || !path
                .symlink_metadata()
                .is_ok_and(|m| m.is_file() && m.len() > 0)
        {
            return false;
        }
        digest_file(&path).is_ok_and(|sum| sum == self.digest)
    }
}

fn digest_file(path: &Path) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut f = fs::File::open(path).map_err(|_| EnvFault)?;
    std::io::copy(&mut f, &mut hasher).map_err(|_| EnvFault)?;
    Ok(format!("{:x}", hasher.finalize()))
}

/// Opaque to callers so an arbitrary directory cannot be passed as a dependency.
pub struct Prepared {
    pub(crate) compiled: usize,
    runtime: String,
    paths: OsString,
    artifacts: Vec<Artifact>,
    base: Vec<PathBuf>,
    root: PathBuf,
}
impl Prepared {
    // Commit to the ordered logical module paths and validated artifact bytes.
    // Exclude cache paths and timing so cold and warm evidence is identical.
    pub(crate) fn evidence(&self) -> String {
        let entries: Vec<_> = self
            .artifacts
            .iter()
            .map(|a| (&a.relative, &a.digest))
            .collect();
        hash(json!(["closure-v1", entries]).to_string())
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn path_for(&self, v: &Verifier<'_>) -> Option<&OsStr> {
        (runtime(v)? == self.runtime
            && private(&self.root)
            && self.artifacts.iter().all(|a| {
                a.valid()
                    && self
                        .base
                        .iter()
                        .all(|d| !d.join(&a.relative).try_exists().unwrap_or(true))
            }))
        .then_some(&self.paths)
    }
}
