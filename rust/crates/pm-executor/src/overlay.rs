//! Linux private overlay cache for independently authorized, pinned manifests.
//! The caller supplies the measured local inventory and owns process isolation.
use crate::{guard, probe, verification::Verifier, workspace_lock, Limits, Termination};
use pm_verifier_domain::ExecutionClass::{self, EnvFault, ResourceLimit, Transport};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

type Result<T> = std::result::Result<T, ExecutionClass>;
fn hash(input: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(input))
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn module(s: &str) -> bool {
    s.is_ascii() && s.len() <= 1024 && probe::valid_declaration(s)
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

/// Validate the Python registry identity. The cache key additionally binds the
/// full version for historical references that contain only the source digest.
struct Entry<'a> {
    name: &'a str,
    source: &'a str,
    version: String,
    deps: Vec<&'a str>,
}
fn parse<'a>(
    reference: &'a str,
    doc: &'a Value,
    v: &Verifier<'_>,
    inventory: &Inventory<'_>,
) -> Result<Entry<'a>> {
    let (name, id) = reference.split_once('@').ok_or(EnvFault)?;
    let source = doc["source"].as_str().ok_or(EnvFault)?;
    if !module(name)
        || !hex(id, 64)
        || doc["module_name"] != name
        || source.is_empty()
        || source.len() > guard::MAX_PROOF_BYTES
        || doc["toolchain"] != v.baseline.lean_toolchain
        || doc["mathlib_rev"] != json!(inventory.mathlib_rev)
        || doc.get("version_sha256").is_some_and(|value| value != id)
    {
        return Err(EnvFault);
    }
    let content = hash(source);
    if doc["content_sha256"] != content {
        return Err(EnvFault);
    }
    let deps = doc["dependencies"]
        .as_array()
        .ok_or(EnvFault)?
        .iter()
        .map(|d| d.as_str().ok_or(EnvFault))
        .collect::<Result<Vec<_>>>()?;
    if deps.len() > 256 || deps.iter().collect::<BTreeSet<_>>().len() != deps.len() {
        return Err(EnvFault);
    }
    let empty = json!([]);
    let builds = doc.get("static_imports").unwrap_or(&empty);
    if builds != &empty {
        for (key, value) in builds.as_object().ok_or(EnvFault)? {
            let digest = value.as_str().ok_or(EnvFault)?;
            if !module(key)
                || !hex(digest, 64)
                || !inventory
                    .required_builds
                    .contains(&format!("{key}@{digest}"))
            {
                return Err(EnvFault);
            }
        }
    }
    let version = hash(
        json!([
            name,
            content,
            v.baseline.lean_toolchain,
            inventory.mathlib_rev,
            deps,
            builds
        ])
        .to_string(),
    );
    if id != version && id != content {
        return Err(EnvFault);
    }
    Ok(Entry {
        name,
        source,
        version,
        deps,
    })
}

pub(crate) struct Budget<'a> {
    v: &'a Verifier<'a>,
    stop: &'a AtomicBool,
    start: Instant,
    left: usize,
}
impl<'a> Budget<'a> {
    pub(crate) fn new(v: &'a Verifier<'a>, stop: &'a AtomicBool) -> Self {
        Self {
            v,
            stop,
            start: Instant::now(),
            left: v.limits.output_bytes,
        }
    }

    pub(crate) fn search_path(&mut self, lake: &Path, version: &str) -> Result<Vec<PathBuf>> {
        let raw = self.invoke(
            lake,
            &[
                OsStr::new("env"),
                OsStr::new("/usr/bin/printenv"),
                OsStr::new("LEAN_PATH"),
            ],
            None,
        )?;
        let base = std::str::from_utf8(&raw)
            .map_err(|_| EnvFault)?
            .strip_suffix('\n')
            .ok_or(EnvFault)?;
        let base: Vec<_> = std::env::split_paths(base).collect();
        if base.is_empty() || base.iter().any(|path| !path.is_absolute()) {
            return Err(EnvFault);
        }
        let measured = self.invoke(self.v.lean, &[OsStr::new("--version")], None)?;
        if !String::from_utf8_lossy(&measured).starts_with(&format!("Lean (version {version},")) {
            return Err(EnvFault);
        }
        Ok(base)
    }
    pub(crate) fn limits(&self) -> Result<Limits> {
        if self.stop.load(Ordering::Acquire) {
            return Err(Transport);
        }
        let timeout = self.v.limits.timeout.saturating_sub(self.start.elapsed());
        if timeout.is_zero() || self.left == 0 {
            return Err(ResourceLimit);
        }
        Ok(Limits {
            timeout,
            output_bytes: self.left,
            ..self.v.limits
        })
    }
    pub(crate) fn lock(&self, path: &Path, write: bool) -> Result<fs::File> {
        workspace_lock(path, write, self.limits()?, self.stop)
            .map_err(|_| EnvFault)?
            .map_err(|stop| match stop {
                Termination::Cancelled => Transport,
                _ => ResourceLimit,
            })
    }
    pub(crate) fn invoke(
        &mut self,
        program: &Path,
        args: &[&OsStr],
        path: Option<&OsStr>,
    ) -> Result<Vec<u8>> {
        self.invoke_with_env(
            program,
            args,
            crate::LeanEnv {
                path,
                sysroot: None,
            },
            &[],
        )
    }

    pub(crate) fn invoke_writable(
        &mut self,
        program: &Path,
        args: &[&OsStr],
        path: Option<&OsStr>,
        writable_binds: &[&Path],
    ) -> Result<Vec<u8>> {
        self.invoke_with_env(
            program,
            args,
            crate::LeanEnv {
                path,
                sysroot: None,
            },
            writable_binds,
        )
    }

    pub(crate) fn invoke_with_env(
        &mut self,
        program: &Path,
        args: &[&OsStr],
        env: crate::LeanEnv<'_>,
        writable_binds: &[&Path],
    ) -> Result<Vec<u8>> {
        let out = crate::run_with_lean_env(
            program,
            args,
            self.v.directory,
            b"",
            &crate::RunOptions {
                limits: self.limits()?,
                sandbox: &self.v.sandbox,
                readonly_stdin: false,
                writable_binds,
                ro_binds: &[],
            },
            self.stop,
            env,
        )
        .map_err(|_| EnvFault)?;
        self.left -= out.diagnostic.len();
        match out.termination {
            Termination::Cancelled => Err(Transport),
            Termination::TimedOut | Termination::OutputLimit => Err(ResourceLimit),
            Termination::Exited(s) if s.success() => Ok(out.diagnostic),
            _ => Err(EnvFault),
        }
    }
}

/// Build a dependency-ordered batch in a dedicated private cache. The reference
/// list and measured inventory come from the authorized plan, never the manifest.
pub fn prepare(
    v: &Verifier<'_>,
    root: &Path,
    plan: &[(&str, &Value)],
    inventory: &Inventory<'_>,
    stop: &AtomicBool,
) -> Result<Prepared> {
    let mut budget = Budget::new(v, stop);
    let runtime = runtime(v).ok_or(EnvFault)?;
    let lake = v.lake.ok_or(EnvFault)?;
    if !private(root)
        || v.directory.canonicalize().as_deref().ok() != Some(v.directory)
        || root.starts_with(v.directory)
        || v.directory.starts_with(root)
        || !v.lean.is_absolute()
        || v.memory_mb == 0
        || v.threads == 0
        || plan.is_empty()
        || plan.len() > 256
        || inventory.mathlib_rev.is_some_and(|s| !hex(s, 40))
        || !inventory
            .required_builds
            .is_subset(inventory.measured_builds)
    {
        return Err(EnvFault);
    }
    let _reader = budget.lock(v.workspace_lock, false)?;
    let version = v
        .baseline
        .checked_deployed_version(v.directory)
        .map_err(|_| EnvFault)?;
    let mut static_names = BTreeSet::new();
    for item in inventory.required_builds {
        let (name, id) = item.split_once('@').ok_or(EnvFault)?;
        if !module(name) || !hex(id, 64) || !static_names.insert(name) {
            return Err(EnvFault);
        }
    }
    let mut names = BTreeSet::new();
    let mut refs = BTreeSet::new();
    let mut entries = Vec::new();
    for &(reference, doc) in plan {
        budget.limits()?;
        let entry = parse(reference, doc, v, inventory)?;
        if !names.insert(entry.name)
            || entry.deps.iter().any(|d| !refs.contains(d))
            || static_names.contains(entry.name)
        {
            return Err(EnvFault);
        }
        refs.insert(reference);
        entries.push((reference, entry));
    }
    // Lake prepends its project and toolchain to inherited LEAN_PATH. Refuse
    // collisions and use the explicitly measured paths for direct compilation.
    let base = budget.search_path(lake, version)?;
    let _writer = budget.lock(&root.join(".pm-overlay.lock"), true)?;
    // Only this cache owns the staging namespace. The exclusive lock rules
    // out any cooperating live builder before recovering an interrupted run.
    for item in fs::read_dir(root).map_err(|_| EnvFault)? {
        let item = item.map_err(|_| EnvFault)?;
        if item.file_name().to_str().is_some_and(|s| {
            s.strip_prefix(".pm-build-")
                .is_some_and(|id| id.len() == 12 && id.bytes().all(|c| c.is_ascii_alphanumeric()))
        }) {
            if !private(&item.path())
                || !item
                    .path()
                    .join(".pm-staging")
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_file() && m.len() == 0)
            {
                continue;
            }
            fs::remove_dir_all(item.path()).map_err(|_| EnvFault)?;
        }
    }
    let mut compiled = 0;
    let mut artifacts: Vec<Artifact> = Vec::new();
    let mut indices = BTreeMap::<&str, usize>::new();
    for (reference, entry) in entries {
        budget.limits()?;
        let relative = PathBuf::from(entry.name.replace('.', "/")).with_extension("olean");
        if base
            .iter()
            .any(|dir| dir.join(&relative).try_exists().unwrap_or(true))
        {
            return Err(EnvFault);
        }
        let deps: Vec<_> = entry.deps.iter().map(|r| &artifacts[indices[r]]).collect();
        let dep_ids = deps.iter().map(|a| &a.digest).collect::<Vec<_>>();
        let key =
            hash(json!([runtime, entry.version, dep_ids, inventory.required_builds]).to_string());
        let directory = root.join(&key);
        if !directory.try_exists().map_err(|_| EnvFault)? {
            let tmp = tempfile::Builder::new()
                .prefix(".pm-build-")
                .rand_bytes(12)
                .tempdir_in(root)
                .map_err(|_| EnvFault)?;
            fs::File::create_new(tmp.path().join(".pm-staging")).map_err(|_| EnvFault)?;
            let src = tmp.path().join("src");
            let out = tmp.path().join("out");
            let source = src.join(&relative).with_extension("lean");
            let object = out.join(&relative);
            for file in [&source, &object] {
                fs::create_dir_all(file.parent().ok_or(EnvFault)?).map_err(|_| EnvFault)?;
            }
            fs::write(&source, entry.source).map_err(|_| EnvFault)?;
            let search = std::env::join_paths(deps.iter().map(|a| &a.directory).chain(base.iter()))
                .map_err(|_| EnvFault)?;
            let memory = v.memory_mb.to_string();
            let threads = v.threads.to_string();
            let args = [
                "-M",
                &memory,
                "-j",
                &threads,
                "-DmaxHeartbeats=400000",
                "-DautoImplicit=false",
                "-R",
            ]
            .map(OsStr::new);
            let mut argv = args.to_vec();
            argv.extend([
                src.as_os_str(),
                OsStr::new("-o"),
                object.as_os_str(),
                source.as_os_str(),
            ]);
            budget.invoke_writable(v.lean, &argv, Some(&search), &[root])?;
            compiled += 1;
            if object.canonicalize().as_ref().ok() != Some(&object)
                || !object
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_file() && m.len() > 0)
            {
                return Err(EnvFault);
            }
            let digest = digest_file(&object)?;
            fs::write(out.join(".sha256"), digest).map_err(|_| EnvFault)?;
            budget.limits()?;
            fs::rename(&out, &directory).map_err(|_| EnvFault)?;
        }
        let marker = directory.join(".sha256");
        if directory.canonicalize().as_ref().ok() != Some(&directory)
            || !marker
                .symlink_metadata()
                .is_ok_and(|m| m.is_file() && m.len() == 64)
        {
            return Err(EnvFault);
        }
        let digest = fs::read_to_string(marker).map_err(|_| EnvFault)?;
        let artifact = Artifact {
            directory,
            relative,
            digest,
        };
        if !artifact.valid() {
            return Err(EnvFault);
        }
        indices.insert(reference, artifacts.len());
        artifacts.push(artifact);
    }
    let paths = std::env::join_paths(artifacts.iter().map(|a| &a.directory).chain(base.iter()))
        .map_err(|_| EnvFault)?;
    budget.limits()?;
    Ok(Prepared {
        compiled,
        runtime,
        paths,
        artifacts,
        base,
        root: root.to_owned(),
    })
}
