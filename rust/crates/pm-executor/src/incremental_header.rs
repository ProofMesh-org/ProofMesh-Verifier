//! A service-owned Lean incremental header snapshot, seeded from a fixed
//! trusted import and exposed only as a read-only Bubblewrap bind.

use crate::{
    guard::ImportHeader,
    lean_path::Resolution,
    run_with_lean_env,
    verification::{Module, Verifier},
    LeanEnv, Limits, RunOptions, SandboxPolicy, Termination,
};
use pm_verifier_domain::ExecutionClass;
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File, Metadata},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

const HEADER: &[u8] = b"import Mathlib\n";
const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";

fn is_exact_mathlib_header(module: &Module<'_>, header: &ImportHeader) -> bool {
    module.target_module.is_none()
        && module.allowed_imports.len() == 1
        && module.allowed_imports.contains("Mathlib")
        && module.source.starts_with("import Mathlib\n")
        && header.imports.as_slice() == ["Mathlib"]
        && header.errors.is_empty()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ArtifactIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    mode: u32,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl ArtifactIdentity {
    fn read(path: &Path) -> Option<Self> {
        let metadata = fs::symlink_metadata(path).ok()?;
        if !metadata.file_type().is_file() || metadata.len() == 0 {
            return None;
        }
        Some(Self::from_metadata(&metadata))
    }

    fn read_executable(path: &Path) -> Option<Self> {
        let metadata = fs::metadata(path).ok()?;
        if !metadata.is_file() || metadata.len() == 0 {
            return None;
        }
        Some(Self::from_metadata(&metadata))
    }

    fn from_metadata(metadata: &Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            len: metadata.len(),
            mode: metadata.mode(),
            mtime: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
            ctime: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
        }
    }
}

/// Service-owned snapshot seeded from the pinned workspace's fixed Mathlib header.
/// The shared workspace lock remains held until this value is dropped.
pub struct MathlibHeaderSnapshot {
    directory: tempfile::TempDir,
    snapshot: PathBuf,
    deps: PathBuf,
    snapshot_identity: ArtifactIdentity,
    deps_identity: ArtifactIdentity,
    lean_identity: ArtifactIdentity,
    lake_identity: ArtifactIdentity,
    lean: PathBuf,
    lake: PathBuf,
    workspace: PathBuf,
    workspace_lock: PathBuf,
    lean_path: OsString,
    memory_mb: u32,
    threads: u16,
    toolchain: String,
    manifest_sha256: String,
    project_revision: String,
    _workspace_reader: File,
}

impl MathlibHeaderSnapshot {
    /// Seed a fixed Mathlib import under the same direct Lean environment used by
    /// verified probes. This is only useful for a Bwrap verifier with a pinned
    /// local Lake baseline; all unsupported cases safely retain the cold path.
    pub fn seed(verifier: &Verifier<'_>, stop: &AtomicBool) -> Result<Self, ExecutionClass> {
        let SandboxPolicy::Bubblewrap { .. } = &verifier.sandbox else {
            return Err(ExecutionClass::EnvFault);
        };
        let Some(lake) = verifier.lake else {
            return Err(ExecutionClass::EnvFault);
        };
        let lean_identity =
            ArtifactIdentity::read_executable(verifier.lean).ok_or(ExecutionClass::EnvFault)?;
        let lake_identity =
            ArtifactIdentity::read_executable(lake).ok_or(ExecutionClass::EnvFault)?;
        if verifier.baseline.lean_toolchain != TOOLCHAIN
            || !verifier.lean.is_absolute()
            || !lake.is_absolute()
            || !verifier.directory.is_absolute()
            || !verifier.workspace_lock.is_absolute()
            || verifier.memory_mb == 0
            || verifier.threads == 0
        {
            return Err(ExecutionClass::EnvFault);
        }
        if stop.load(Ordering::Acquire) {
            return Err(ExecutionClass::Transport);
        }

        let start = Instant::now();
        let _workspace_reader =
            match crate::workspace_lock(verifier.workspace_lock, false, verifier.limits, stop) {
                Ok(Ok(lock)) => lock,
                Ok(Err(Termination::Cancelled)) => return Err(ExecutionClass::Transport),
                Ok(Err(_)) => return Err(ExecutionClass::ResourceLimit),
                Err(_) => return Err(ExecutionClass::EnvFault),
            };
        if stop.load(Ordering::Acquire) {
            return Err(ExecutionClass::Transport);
        }
        if verifier
            .baseline
            .checked_deployed_version(verifier.directory)
            .is_err()
        {
            return Err(ExecutionClass::EnvFault);
        }
        let remaining = remaining_limits(verifier.limits, start)?;
        let lean_path = match crate::lean_path::resolve(verifier, lake, remaining, stop) {
            Resolution::Cached(path) => path,
            Resolution::Cancelled => return Err(ExecutionClass::Transport),
            Resolution::ResourceLimit(_) => return Err(ExecutionClass::ResourceLimit),
            Resolution::Unsupported | Resolution::EnvFault(_) => {
                return Err(ExecutionClass::EnvFault)
            }
        };
        let remaining = remaining_limits(verifier.limits, start)?;
        let version = verifier
            .baseline
            .checked_deployed_version(verifier.directory)
            .map_err(|_| ExecutionClass::EnvFault)?;
        let version_args = [OsStr::new("--version")];
        let version_output = run_with_lean_env(
            verifier.lean,
            &version_args,
            verifier.directory,
            b"",
            &RunOptions {
                limits: remaining,
                sandbox: &verifier.sandbox,
                readonly_stdin: true,
                writable_binds: &[],
                ro_binds: &[],
            },
            stop,
            LeanEnv {
                path: Some(lean_path.as_os_str()),
                sysroot: None,
            },
        )
        .map_err(|_| ExecutionClass::EnvFault)?;
        match version_output.termination {
            Termination::Cancelled => return Err(ExecutionClass::Transport),
            Termination::TimedOut | Termination::OutputLimit => {
                return Err(ExecutionClass::ResourceLimit)
            }
            Termination::Exited(status) if !status.success() => {
                return Err(ExecutionClass::EnvFault)
            }
            Termination::Exited(_) => {}
        }
        let reported_version = String::from_utf8_lossy(&version_output.diagnostic);
        let reported_version = reported_version
            .trim()
            .strip_prefix("Lean (version ")
            .and_then(|value| value.split_once(", ").map(|(version, _)| version));
        if reported_version != Some(version) {
            return Err(ExecutionClass::EnvFault);
        }
        let remaining = remaining_limits(verifier.limits, start)?;

        let directory = tempfile::Builder::new()
            .prefix("proofmesh-incremental-header-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .map_err(|_| ExecutionClass::EnvFault)?;
        let snapshot = directory.path().join("mathlib-header.snapshot");
        let save_arg = format!("--incr-header-save={}", snapshot.display());
        let memory = verifier.memory_mb.to_string();
        let threads = verifier.threads.to_string();
        let args = [
            OsStr::new("-M"),
            OsStr::new(&memory),
            OsStr::new("-j"),
            OsStr::new(&threads),
            OsStr::new("-DmaxHeartbeats=400000"),
            OsStr::new("-DautoImplicit=false"),
            OsStr::new(&save_arg),
            OsStr::new("--stdin"),
        ];
        let output = run_with_lean_env(
            verifier.lean,
            &args,
            verifier.directory,
            HEADER,
            &RunOptions {
                limits: remaining,
                sandbox: &verifier.sandbox,
                readonly_stdin: true,
                writable_binds: &[directory.path()],
                ro_binds: &[],
            },
            stop,
            LeanEnv {
                path: Some(lean_path.as_os_str()),
                sysroot: None,
            },
        )
        .map_err(|_| ExecutionClass::EnvFault)?;
        match output.termination {
            Termination::Cancelled => return Err(ExecutionClass::Transport),
            Termination::TimedOut | Termination::OutputLimit => {
                return Err(ExecutionClass::ResourceLimit)
            }
            Termination::Exited(status) if !status.success() => {
                return Err(ExecutionClass::EnvFault)
            }
            Termination::Exited(_) => {}
        }

        let deps = PathBuf::from(format!("{}.deps", snapshot.display()));
        for artifact in [&snapshot, &deps] {
            let identity = ArtifactIdentity::read(artifact).ok_or(ExecutionClass::EnvFault)?;
            if identity.mode & 0o222 == 0 {
                return Err(ExecutionClass::EnvFault);
            }
            fs::set_permissions(artifact, fs::Permissions::from_mode(0o444))
                .map_err(|_| ExecutionClass::EnvFault)?;
        }
        let snapshot_identity =
            ArtifactIdentity::read(&snapshot).ok_or(ExecutionClass::EnvFault)?;
        let deps_identity = ArtifactIdentity::read(&deps).ok_or(ExecutionClass::EnvFault)?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o500))
            .map_err(|_| ExecutionClass::EnvFault)?;

        Ok(Self {
            directory,
            snapshot,
            deps,
            snapshot_identity,
            deps_identity,
            lean_identity,
            lake_identity,
            lean: verifier.lean.to_path_buf(),
            lake: lake.to_path_buf(),
            workspace: verifier.directory.to_path_buf(),
            workspace_lock: verifier.workspace_lock.to_path_buf(),
            lean_path,
            memory_mb: verifier.memory_mb,
            threads: verifier.threads,
            toolchain: verifier.baseline.lean_toolchain.to_owned(),
            manifest_sha256: verifier.baseline.lake_manifest_sha256.to_owned(),
            project_revision: verifier.baseline.project_revision.to_owned(),
            _workspace_reader,
        })
    }

    pub(crate) fn snapshot_path(&self) -> &Path {
        &self.snapshot
    }

    pub(crate) fn bind_path(&self) -> &Path {
        self.directory.path()
    }

    pub(crate) fn matches(
        &self,
        verifier: &Verifier<'_>,
        effective_lean_path: Option<&OsStr>,
    ) -> bool {
        let Some(lake) = verifier.lake else {
            return false;
        };
        effective_lean_path == Some(self.lean_path.as_os_str())
            && verifier.lean == self.lean
            && lake == self.lake
            && verifier.directory == self.workspace
            && verifier.workspace_lock == self.workspace_lock
            && verifier.memory_mb == self.memory_mb
            && verifier.threads == self.threads
            && ArtifactIdentity::read_executable(verifier.lean).as_ref()
                == Some(&self.lean_identity)
            && ArtifactIdentity::read_executable(lake).as_ref() == Some(&self.lake_identity)
            && verifier.baseline.lean_toolchain == self.toolchain
            && verifier.baseline.lake_manifest_sha256 == self.manifest_sha256
            && verifier.baseline.project_revision == self.project_revision
            && ArtifactIdentity::read(&self.snapshot).as_ref() == Some(&self.snapshot_identity)
            && ArtifactIdentity::read(&self.deps).as_ref() == Some(&self.deps_identity)
    }

    pub(crate) fn matches_module(
        &self,
        verifier: &Verifier<'_>,
        module: &Module<'_>,
        header: &ImportHeader,
        effective_lean_path: Option<&OsStr>,
        strict: bool,
        prewarm_active: bool,
    ) -> bool {
        strict
            && !prewarm_active
            && matches!(verifier.sandbox, SandboxPolicy::Bubblewrap { .. })
            && is_exact_mathlib_header(module, header)
            && self.matches(verifier, effective_lean_path)
    }
}

impl Drop for MathlibHeaderSnapshot {
    fn drop(&mut self) {
        // Restore owner write permission so TempDir can remove the private cache.
        let _ = fs::set_permissions(self.directory.path(), fs::Permissions::from_mode(0o700));
    }
}

fn remaining_limits(limits: Limits, start: Instant) -> Result<Limits, ExecutionClass> {
    let timeout = limits.timeout.saturating_sub(start.elapsed());
    if timeout.is_zero() || limits.output_bytes == 0 || limits.address_space_bytes == 0 {
        return Err(ExecutionClass::ResourceLimit);
    }
    Ok(Limits { timeout, ..limits })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn imports(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn module<'a>(source: &'a str, allowed_imports: &'a BTreeSet<String>) -> Module<'a> {
        Module {
            source,
            signatures: &["theorem demo : True"],
            allowed_imports,
            target_module: None,
        }
    }

    #[test]
    fn exact_header_is_selected_from_real_guard_parse_only() {
        let exact_source = "import Mathlib\ntheorem demo : True := by trivial\n";
        let exact_allowed = imports(&["Mathlib"]);
        let exact = module(exact_source, &exact_allowed);
        let exact_header = crate::guard::check_import_header(
            exact.source,
            Some(exact.allowed_imports),
            exact.target_module,
            crate::guard::MAX_COMMUNITY_IMPORTS,
        )
        .unwrap();
        assert!(is_exact_mathlib_header(&exact, &exact_header));

        let repeated_source = "import Mathlib\nimport Mathlib\ntheorem demo : True := by trivial\n";
        let repeated_allowed = imports(&["Mathlib"]);
        let repeated = module(repeated_source, &repeated_allowed);
        let repeated_header = crate::guard::check_import_header(
            repeated.source,
            Some(repeated.allowed_imports),
            repeated.target_module,
            crate::guard::MAX_COMMUNITY_IMPORTS,
        )
        .unwrap();
        assert!(!is_exact_mathlib_header(&repeated, &repeated_header));

        let extra_source = "import Mathlib\nimport Lean\ntheorem demo : True := by trivial\n";
        let extra_allowed = imports(&["Mathlib", "Lean"]);
        let extra = module(extra_source, &extra_allowed);
        let extra_header = crate::guard::check_import_header(
            extra.source,
            Some(extra.allowed_imports),
            extra.target_module,
            crate::guard::MAX_COMMUNITY_IMPORTS,
        )
        .unwrap();
        assert!(!is_exact_mathlib_header(&extra, &extra_header));

        let submodule_source =
            "import Mathlib.Data.Nat.Prime.Defs\ntheorem demo : True := by trivial\n";
        let submodule_allowed = imports(&["Mathlib"]);
        let submodule = module(submodule_source, &submodule_allowed);
        let submodule_header = crate::guard::check_import_header(
            submodule.source,
            Some(submodule.allowed_imports),
            submodule.target_module,
            crate::guard::MAX_COMMUNITY_IMPORTS,
        )
        .unwrap();
        assert!(!is_exact_mathlib_header(&submodule, &submodule_header));
    }
}
