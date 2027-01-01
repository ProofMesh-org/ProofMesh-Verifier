//! Baseline-keyed `LEAN_PATH` cache to avoid re-spawning `lake env` on every
//! L1/template/probe Lean verification against an immutable workspace.

use crate::verification::Verifier;
#[cfg(target_os = "linux")]
use crate::{Limits, Termination};
use std::ffi::OsString;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::{
    collections::HashMap,
    env,
    ffi::OsStr,
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, OnceLock,
    },
    time::Duration,
};

#[cfg(target_os = "linux")]
const MAX_CACHE_ENTRIES: usize = 32;
#[cfg(target_os = "linux")]
const MAX_LAKEFILE_BYTES: u64 = 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_PRINTENV_OUTPUT_BYTES: usize = 65_536;
#[cfg(target_os = "linux")]
const MAX_PRINTENV_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(target_os = "linux")]
const PRINTENV_BIN: &str = "/usr/bin/printenv";

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) enum Resolution {
    /// Carry a one-thread fallback into this probe only, never future cache hits.
    Cached(OsString, u16),
    /// Optimization is explicitly unsupported on this host/configuration; fall
    /// back cleanly to `lake env <lean>`.
    Unsupported,
    /// `lake env /usr/bin/printenv LEAN_PATH` was executed and failed or
    /// returned invalid/unusable output; stop verification fail-closed.
    EnvFault(String),
    Cancelled,
    TimedOut,
    ResourceLimit(&'static str),
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    directory: PathBuf,
    lean: PathBuf,
    lake: PathBuf,
    lean_toolchain: String,
    lake_manifest_sha256: String,
    project_revision: String,
    lakefile_toml_sha256: Option<[u8; 32]>,
    lakefile_lean_sha256: Option<[u8; 32]>,
    lake_identity: (u64, u64, u64, i64, i64),
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct CachedEntry {
    lean_path: OsString,
    /// Snapshot of `(path, is_dir)` captured when `lake env` resolved this entry.
    /// Any directory removal (`true -> false`) or newly materialized build dir
    /// (`false -> true`) invalidates the cached entry on lookup.
    dir_states: Vec<(PathBuf, bool)>,
}

#[cfg(target_os = "linux")]
impl CachedEntry {
    fn is_valid(&self) -> bool {
        self.dir_states
            .iter()
            .all(|(path, existed)| path.is_dir() == *existed)
    }
}

#[cfg(target_os = "linux")]
fn cache() -> &'static Mutex<HashMap<CacheKey, CachedEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<CacheKey, CachedEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(target_os = "linux")]
fn hash_optional_file(path: &Path) -> Option<Option<[u8; 32]>> {
    use sha2::{Digest, Sha256};
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
    };
    if !meta.is_file() || meta.len() > MAX_LAKEFILE_BYTES {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_LAKEFILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_LAKEFILE_BYTES {
        return None;
    }
    Some(Some(Sha256::digest(&buf).into()))
}

#[cfg(target_os = "linux")]
fn build_key(v: &Verifier<'_>, lake: &Path) -> Option<CacheKey> {
    if !v.directory.is_absolute() || !v.lean.is_absolute() || !lake.is_absolute() {
        return None;
    }
    let meta = fs::metadata(lake).ok()?;
    if !meta.is_file() {
        return None;
    }
    let lakefile_toml_sha256 = hash_optional_file(&v.directory.join("lakefile.toml"))?;
    let lakefile_lean_sha256 = hash_optional_file(&v.directory.join("lakefile.lean"))?;
    Some(CacheKey {
        directory: v.directory.to_path_buf(),
        lean: v.lean.to_path_buf(),
        lake: lake.to_path_buf(),
        lean_toolchain: v.baseline.lean_toolchain.to_owned(),
        lake_manifest_sha256: v.baseline.lake_manifest_sha256.to_owned(),
        project_revision: v.baseline.project_revision.to_owned(),
        lakefile_toml_sha256,
        lakefile_lean_sha256,
        lake_identity: (
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime(),
            meta.mtime_nsec(),
        ),
    })
}

#[cfg(target_os = "linux")]
fn parse_lean_path(raw: &[u8]) -> Option<(OsString, Vec<PathBuf>)> {
    let text = std::str::from_utf8(raw).ok()?;
    let line = text.strip_suffix('\n')?;
    if line.is_empty() || line.contains(['\n', '\r', '\0']) {
        return None;
    }
    let paths: Vec<PathBuf> = env::split_paths(line).collect();
    if paths.is_empty()
        || paths.iter().any(|p| {
            p.as_os_str().is_empty()
                || !p.is_absolute()
                || p.components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
        })
    {
        return None;
    }
    let joined = env::join_paths(&paths).ok()?;
    Some((joined, paths))
}

/// Resolve and cache `LEAN_PATH` for a verified immutable workspace.
///
/// The caller must already hold `workspace_lock` and have validated
/// `v.baseline.checked_version(v.directory)` before calling this helper.
#[cfg(target_os = "linux")]
pub(crate) fn resolve(
    v: &Verifier<'_>,
    lake: &Path,
    limits: Limits,
    stop: &AtomicBool,
) -> Resolution {
    if stop.load(Ordering::Acquire) {
        return Resolution::Cancelled;
    }
    if limits.timeout.is_zero() {
        return Resolution::TimedOut;
    }
    if limits.output_bytes == 0 {
        return Resolution::ResourceLimit("verification diagnostic budget exceeded");
    }
    if !Path::new(PRINTENV_BIN).is_file() {
        return Resolution::Unsupported;
    }
    let Some(key) = build_key(v, lake) else {
        return Resolution::Unsupported;
    };
    {
        let mut guard = cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(&key) {
            if entry.is_valid() {
                return Resolution::Cached(entry.lean_path.clone(), v.threads);
            }
            guard.remove(&key);
        }
    }

    let probe_limits = Limits {
        timeout: limits.timeout.min(MAX_PRINTENV_TIMEOUT),
        output_bytes: limits.output_bytes.min(MAX_PRINTENV_OUTPUT_BYTES),
        ..limits
    };
    // Lake initializes Lean before a forwarded -j can take effect.
    let mut effective_threads = v.threads;
    let out = match crate::thread_budget::run(v.threads, probe_limits, stop, |threads, limits| {
        effective_threads = threads;
        crate::run_with_lean_env(
            lake,
            &[
                OsStr::new("env"),
                OsStr::new(PRINTENV_BIN),
                OsStr::new("LEAN_PATH"),
            ],
            v.directory,
            b"",
            &crate::RunOptions {
                limits,
                sandbox: &v.sandbox,
                readonly_stdin: false,
                writable_binds: &[],
                ro_binds: &[],
            },
            stop,
            crate::LeanEnv {
                threads: Some(threads),
                ..Default::default()
            },
        )
    }) {
        Ok(out) => out,
        Err(e) => {
            return Resolution::EnvFault(format!("failed to resolve LEAN_PATH via lake env: {e}"))
        }
    };

    match out.termination {
        Termination::Cancelled => Resolution::Cancelled,
        Termination::TimedOut => Resolution::TimedOut,
        Termination::OutputLimit => {
            if limits.output_bytes < MAX_PRINTENV_OUTPUT_BYTES {
                Resolution::ResourceLimit("verification diagnostic budget exceeded")
            } else {
                Resolution::EnvFault(
                    "failed to resolve LEAN_PATH via lake env: output exceeded limit".into(),
                )
            }
        }
        Termination::Exited(status) if status.success() => {
            let Some((joined, paths)) = parse_lean_path(&out.diagnostic) else {
                return Resolution::EnvFault("invalid LEAN_PATH output from lake env".into());
            };
            let dir_states: Vec<(PathBuf, bool)> =
                paths.into_iter().map(|p| (p.clone(), p.is_dir())).collect();
            if !dir_states.iter().any(|(_, exists)| *exists) {
                return Resolution::EnvFault(
                    "resolved LEAN_PATH contains no existing directories".into(),
                );
            }
            let entry = CachedEntry {
                lean_path: joined.clone(),
                dir_states,
            };
            let mut guard = cache().lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= MAX_CACHE_ENTRIES && !guard.contains_key(&key) {
                guard.clear();
            }
            guard.insert(key, entry);
            Resolution::Cached(joined, effective_threads)
        }
        Termination::Exited(status)
            if crate::thread_budget::exhausted(&status, &out.diagnostic) =>
        {
            Resolution::ResourceLimit(crate::probe_classify::THREAD_LIMIT)
        }
        Termination::Exited(status) => Resolution::EnvFault(format!(
            "failed to resolve LEAN_PATH via lake env ({status})"
        )),
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn resolve(
    _v: &Verifier<'_>,
    _lake: &Path,
    _limits: crate::Limits,
    _stop: &std::sync::atomic::AtomicBool,
) -> Resolution {
    Resolution::Unsupported
}

/// Evict any cached `LEAN_PATH` entries for `directory` (called after a write-locked
/// `lake build` in case the Lake environment layout changed).
#[cfg(target_os = "linux")]
pub(crate) fn invalidate_directory(directory: &Path) {
    let mut guard = cache().lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|key, _| key.directory != directory);
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn invalidate_directory(_directory: &Path) {}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::parse_lean_path;
    use std::ffi::OsString;

    #[test]
    fn parse_lean_path_requires_single_line_of_absolute_paths() {
        assert_eq!(
            parse_lean_path(b"/opt/lean/lib/lean:/project/.lake/build/lib/lean\n")
                .map(|(joined, _)| joined),
            Some(OsString::from(
                "/opt/lean/lib/lean:/project/.lake/build/lib/lean"
            ))
        );
        assert_eq!(parse_lean_path(b""), None);
        assert_eq!(parse_lean_path(b"\n"), None);
        assert_eq!(parse_lean_path(b"/opt/lean/lib/lean"), None);
        assert_eq!(parse_lean_path(b"relative/path\n"), None);
        assert_eq!(parse_lean_path(b"/opt/lean/../etc\n"), None);
        assert_eq!(parse_lean_path(b"/abs/ok::/abs/two\n"), None);
        assert_eq!(
            parse_lean_path(b"warning: lake notice\n/opt/lean/lib/lean\n"),
            None
        );
        assert_eq!(parse_lean_path(b"/opt/lean/lib/lean\r\n"), None);
        assert_eq!(parse_lean_path(b"/opt/lean\0/lib\n"), None);
    }
}
