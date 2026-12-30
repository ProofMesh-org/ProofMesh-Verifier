use super::{
    digest_file, hash,
    manifest::{hex, module, parse},
    private, runtime, Artifact, Budget, Inventory, Prepared, Result,
};
use crate::verification::Verifier;
use pm_verifier_domain::ExecutionClass::EnvFault;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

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
