//! Local export in an independently admitted heavy environment. No queue or upload.
use crate::{
    overlay::Budget,
    preflight::valid_target,
    probe::valid_declaration,
    verification::{Module, Verifier},
};
use pm_verifier_domain::{
    CertificateArtifact, CertificateDependency,
    ExecutionClass::{self, EnvFault, ResourceLimit},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet, ffi::OsStr, fs, io::Read, os::unix::fs::OpenOptionsExt, path::Path,
    sync::atomic::AtomicBool,
};
const MAGIC: &[u8] = b"KPRF\x01";
const MAX: u64 = 8 * 1024 * 1024;
type Result<T> = std::result::Result<T, ExecutionClass>;
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn read(path: &Path, remaining: &mut u64) -> Result<Vec<u8>> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| EnvFault)?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(EnvFault);
    }
    let limit = MAX.min(*remaining);
    let mut data = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|_| EnvFault)?;
    if data.len() as u64 > limit {
        return Err(ResourceLimit);
    }
    if !data.starts_with(MAGIC) || data.len() <= MAGIC.len() {
        return Err(EnvFault);
    }
    *remaining -= data.len() as u64;
    Ok(data)
}
fn dependencies(log: &[u8], target: &str) -> Result<Vec<String>> {
    let mut lines = std::str::from_utf8(log)
        .map_err(|_| EnvFault)?
        .lines()
        .filter_map(|s| s.strip_prefix("MODULES "));
    let line = lines.next().ok_or(EnvFault)?;
    if lines.next().is_some() || line.len() > 128 * 1024 {
        return Err(EnvFault);
    }
    let mut seen = BTreeSet::new();
    let mut names = Vec::new();
    for name in line.split_ascii_whitespace() {
        if !name.is_ascii() || !valid_declaration(name) || !seen.insert(name) {
            return Err(EnvFault);
        }
        if name != target {
            names.push(name.to_owned());
        }
    }
    if !seen.contains(target) || names.len() > 4096 {
        return Err(EnvFault);
    }
    Ok(names)
}

/// The caller pins both the source digest and the exact proposition independently
/// of the submission. The verifier never accepts a job-supplied executable.
pub fn export(
    v: &Verifier<'_>,
    module: &Module<'_>,
    statement: &str,
    source_sha256: &str,
    stop: &AtomicBool,
) -> Result<CertificateArtifact> {
    let target = module.target_module.ok_or(EnvFault)?;
    if !valid_target(target)
        || statement.trim().is_empty()
        || statement.len() > 16384
        || statement.contains('\0')
        || module.source.len() > crate::guard::MAX_PROOF_BYTES
        || sha(module.source.as_bytes()) != source_sha256
        || module.signatures != [format!("theorem {target} : {statement}")]
    {
        return Err(EnvFault);
    }
    let mut budget = Budget::new(v, stop);
    let _reader = budget.lock(v.workspace_lock, false)?;
    let checked = v.verify(module, stop);
    if !checked.ok || !checked.compiler_checked {
        return Err(checked.execution_class.unwrap_or(EnvFault));
    }
    let checker = v.directory.join(".lake/build/bin/checklemma");
    if checker.canonicalize().as_ref().ok() != Some(&checker) || !checker.is_file() {
        return Err(EnvFault);
    }
    let version = v
        .baseline
        .checked_deployed_version(v.directory)
        .map_err(|_| EnvFault)?;
    let base = budget.search_path(v.lake.ok_or(EnvFault)?, version)?;
    let relative = target.replace('.', "/");
    if base.iter().any(|dir| {
        dir.join(&relative)
            .with_extension("olean")
            .try_exists()
            .unwrap_or(true)
    }) {
        return Err(EnvFault);
    }
    let tmp = tempfile::tempdir().map_err(|_| EnvFault)?;
    let root = tmp.path();
    let input = root.join(&relative).with_extension("lean");
    let object = input.with_extension("olean");
    let proposition = root.join("statement.txt");
    fs::create_dir_all(input.parent().ok_or(EnvFault)?).map_err(|_| EnvFault)?;
    fs::write(&input, module.source).map_err(|_| EnvFault)?;
    fs::write(&proposition, statement).map_err(|_| EnvFault)?;
    let search = std::env::join_paths(&base).map_err(|_| EnvFault)?;
    let memory = v.memory_mb.to_string();
    let threads = v.threads.to_string();
    let mut args = [
        "-M",
        &memory,
        "-j",
        &threads,
        "-DmaxHeartbeats=400000",
        "-DautoImplicit=false",
        "-R",
    ]
    .map(OsStr::new)
    .to_vec();
    args.extend([
        root.as_os_str(),
        OsStr::new("-o"),
        object.as_os_str(),
        input.as_os_str(),
    ]);
    budget.invoke_writable(v.lean, &args, Some(&search), &[root])?;
    if !object
        .symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() > 0)
    {
        return Err(EnvFault);
    }
    let paths = std::env::join_paths(std::iter::once(root).chain(base.iter().map(|p| p.as_path())))
        .map_err(|_| EnvFault)?;
    let check = OsStr::new("check");
    let name = OsStr::new(target);
    // Lean.findSysroot otherwise tries to spawn "lean" through PATH, which
    // is intentionally absent in the executor. Ask the pinned compiler.
    let prefix = budget.invoke(v.lean, &[OsStr::new("--print-prefix")], None)?;
    let sysroot_text = std::str::from_utf8(&prefix)
        .map_err(|_| EnvFault)?
        .trim_end();
    let sysroot = Path::new(sysroot_text);
    if !sysroot.is_absolute() || !sysroot.is_dir() || sysroot_text.contains(['\r', '\n']) {
        return Err(EnvFault);
    }
    let mut invoke = |args: &[&OsStr]| {
        budget.invoke_with_env(
            &checker,
            args,
            crate::LeanEnv {
                threads: Some(v.threads),
                path: Some(&paths),
                sysroot: Some(sysroot),
                probe_exe: None,
            },
            &[root],
        )
    };
    let log = invoke(&[name, proposition.as_os_str(), check])?;
    let list = dependencies(&log, target)?;
    let mut paths_out = Vec::new();
    let mut dependencies = Vec::new();
    let mut remaining = 64 * 1024 * 1024;
    let deps_dir = root.join("deps");
    fs::create_dir(&deps_dir).map_err(|_| EnvFault)?;
    for dep in list {
        let file = deps_dir.join(format!("{dep}.kproof"));
        invoke(&[
            OsStr::new("--export-kproof"),
            OsStr::new(&dep),
            file.as_os_str(),
        ])?;
        dependencies.push(CertificateDependency {
            module: dep,
            sha256: sha(&read(&file, &mut remaining)?),
        });
        paths_out.push(file);
    }
    let leaf = root.join("leaf.kproof");
    invoke(&[OsStr::new("--export-kproof"), name, leaf.as_os_str()])?;
    let bytes = read(&leaf, &mut remaining)?;
    let mut args = vec![
        OsStr::new("--check-kproof"),
        name,
        proposition.as_os_str(),
        check,
        leaf.as_os_str(),
    ];
    args.extend(paths_out.iter().map(|p| p.as_os_str()));
    invoke(&args)?;
    let mut recheck = 64 * 1024 * 1024;
    if read(&leaf, &mut recheck)? != bytes
        || fs::read(&proposition).map_err(|_| EnvFault)? != statement.as_bytes()
    {
        return Err(EnvFault);
    }
    for (path, dep) in paths_out.iter().zip(&dependencies) {
        if sha(&read(path, &mut recheck)?) != dep.sha256 {
            return Err(EnvFault);
        }
    }
    budget.limits()?;
    Ok(CertificateArtifact {
        source_sha256: source_sha256.to_owned(),
        sha256: sha(&bytes),
        bytes,
        dependencies,
    })
}
