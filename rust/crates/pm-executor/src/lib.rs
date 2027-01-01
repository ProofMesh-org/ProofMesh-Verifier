//! Local subprocess execution for trusted compiler invocations. No network or Host policy.
use std::{
    ffi::OsStr,
    io,
    path::{Path, PathBuf},
    process::ExitStatus,
    sync::atomic::AtomicBool,
    time::Duration,
};

mod baseline;
mod diagnostics;
pub use baseline::{run_baseline_probe, TrustedBaseline};
pub mod capacity;
#[cfg(target_os = "linux")]
pub mod certificate;
#[cfg(target_os = "linux")]
pub mod closure;
pub mod guard;
mod lean_path;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub mod overlay;
#[cfg(target_os = "linux")]
pub mod preflight;
pub mod prewarm;
mod probe;
mod probe_classify;
mod reflector;
pub mod resources;
mod scope;
pub mod settings;
mod thread_budget;
pub use probe::{run_trusted_probe, LeanProbe, ProbeOutcome};

/// Sentinel for `Limits::address_space_bytes` meaning "inherit the process's
/// existing `RLIMIT_AS` without lowering it".
///
/// Lean 4 reserves ~1 GiB of virtual stack space per OS thread plus multi-GiB
/// `.olean` memory mappings, so even a proof using <8 GiB physical RSS can
/// exceed 800 GiB of virtual address space (`VmSize`). Enforcing a low
/// `RLIMIT_AS` causes `pthread_create()` to fail with `EAGAIN` ("failed to
/// create thread: Resource temporarily unavailable"). Physical memory for Lean
/// is enforced via `-M <memory_mb>` and container cgroup `memory.max`.
pub const UNLIMITED_ADDRESS_SPACE: u64 = u64::MAX;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub timeout: Duration,
    /// Maximum bytes retained from stdout and stderr combined. Overflow stops the job.
    pub output_bytes: usize,
    /// Per-process virtual address-space hard ceiling, inherited by children.
    /// Pass `UNLIMITED_ADDRESS_SPACE` to inherit the caller's existing `RLIMIT_AS`.
    pub address_space_bytes: u64,
}

/// Subprocess OS isolation policy for Lean/Lake/toolkit invocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxPolicy {
    /// Execute directly with unconditional Linux `pre_exec` hardening
    /// (`PR_SET_PDEATHSIG`, `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE=0`).
    /// When `readonly_stdin` is true, direct `lean --stdin` probes (`lake.is_none()`)
    /// additionally enforce `RLIMIT_FSIZE=0`.
    Direct { readonly_stdin: bool },
    /// Wrap execution in `bubblewrap` (`bwrap`) with user/net/pid/ipc/uts
    /// namespaces, read-only rootfs (`--ro-bind / /`), `/dev`, `/proc`, and
    /// private `/tmp`. Writable bind mounts are granted only for Lake builds,
    /// overlay caches, and certificate/preflight scratch directories.
    Bubblewrap {
        bwrap_bin: PathBuf,
        readonly_stdin: bool,
    },
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self::Direct {
            readonly_stdin: false,
        }
    }
}

impl SandboxPolicy {
    pub fn readonly_stdin(&self) -> bool {
        match self {
            Self::Direct { readonly_stdin } | Self::Bubblewrap { readonly_stdin, .. } => {
                *readonly_stdin
            }
        }
    }
}

/// Execution options pairing resource [`Limits`] with an OS [`SandboxPolicy`]
/// and per-invocation bind/write permissions.
#[derive(Debug, Clone)]
pub struct RunOptions<'a> {
    pub limits: Limits,
    pub sandbox: &'a SandboxPolicy,
    pub readonly_stdin: bool,
    pub writable_binds: &'a [&'a Path],
    pub ro_binds: &'a [&'a Path],
}

/// Pure helper parsing `/proc/self/status` fields to verify external OS
/// isolation: `NoNewPrivs: 1` and zero effective capabilities inside either
/// a container (`/.dockerenv` or `/run/.containerenv`) or a hardened unit
/// with an empty capability bounding set (`CapBnd: 0000000000000000`).
pub fn parse_external_isolation_status(status: &str, in_container: bool) -> bool {
    let mut no_new_privs = false;
    let mut cap_eff_zero = false;
    let mut cap_bnd_zero = false;
    for line in status.lines() {
        if let Some(val) = line.strip_prefix("NoNewPrivs:") {
            no_new_privs = val.trim() == "1";
        } else if let Some(val) = line.strip_prefix("CapEff:") {
            cap_eff_zero = val.trim() == "0000000000000000";
        } else if let Some(val) = line.strip_prefix("CapBnd:") {
            cap_bnd_zero = val.trim() == "0000000000000000";
        }
    }
    no_new_privs && cap_eff_zero && (in_container || cap_bnd_zero)
}

/// Detect whether the current process already runs inside an externally
/// isolated container or hardened systemd unit.
pub fn detect_external_isolation() -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
            return false;
        };
        let in_container =
            Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();
        parse_external_isolation_status(&status, in_container)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Locate a trusted system `bwrap` binary in standard absolute paths.
pub fn default_bwrap_path() -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        for candidate in ["/usr/bin/bwrap", "/bin/bwrap", "/usr/local/bin/bwrap"] {
            let path = Path::new(candidate);
            if path
                .metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            {
                return Some(path.to_path_buf());
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Verify that `bwrap_bin` can create unprivileged namespaces and a read-only
/// rootfs. Returns an actionable diagnostic (including Ubuntu 24.04 AppArmor
/// `apparmor_restrict_unprivileged_userns` guidance) on failure.
pub fn probe_bwrap(bwrap_bin: &Path) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        linux::probe_bwrap(bwrap_bin)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = bwrap_bin;
        Err("bubblewrap sandboxing requires Linux".into())
    }
}

#[derive(Debug)]
pub enum Termination {
    Exited(ExitStatus),
    TimedOut,
    Cancelled,
    OutputLimit,
}
#[derive(Debug)]
pub struct Output {
    pub termination: Termination,
    pub diagnostic: Vec<u8>,
    pub elapsed: Duration,
    pub peak_rss_kb: Option<u64>,
}

std::thread_local! {
    static THREAD_PEAK_RSS_KB: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn reset_thread_peak_rss_kb() {
    THREAD_PEAK_RSS_KB.with(|cell| cell.set(None));
}

pub(crate) fn take_thread_peak_rss_kb() -> Option<u64> {
    THREAD_PEAK_RSS_KB.with(|cell| cell.get())
}

pub(crate) fn record_thread_peak_rss_kb(peak_rss_kb: Option<u64>) {
    if let Some(kb) = peak_rss_kb {
        THREAD_PEAK_RSS_KB.with(|cell| {
            cell.set(Some(cell.get().map_or(kb, |prev| prev.max(kb))));
        });
    }
}

/// Run an absolute executable directly, with an empty inherited environment.
/// `directory` is the caller's existing work directory. Source input is anonymous.
/// The caller is responsible for filesystem/network isolation and artifact admission.
pub fn run(
    program: &Path,
    args: &[&OsStr],
    directory: &Path,
    input: &[u8],
    limits: Limits,
    cancelled: &AtomicBool,
) -> io::Result<Output> {
    let sandbox = SandboxPolicy::default();
    run_with_options(
        program,
        args,
        directory,
        input,
        &RunOptions {
            limits,
            sandbox: &sandbox,
            readonly_stdin: false,
            writable_binds: &[],
            ro_binds: &[],
        },
        cancelled,
    )
}

/// Run an absolute executable under an explicit [`RunOptions`] sandbox configuration.
pub fn run_with_options(
    program: &Path,
    args: &[&OsStr],
    directory: &Path,
    input: &[u8],
    options: &RunOptions<'_>,
    cancelled: &AtomicBool,
) -> io::Result<Output> {
    run_with_lean_env(
        program,
        args,
        directory,
        input,
        options,
        cancelled,
        LeanEnv::default(),
    )
}

/// Explicit allowlist, independent of the service process environment.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Default)]
pub(crate) struct LeanEnv<'a> {
    pub(crate) path: Option<&'a OsStr>,
    pub(crate) threads: Option<u16>,
    pub(crate) sysroot: Option<&'a Path>,
    /// Host executable to track when a wrapper starts the primary Lean probe.
    pub(crate) probe_exe: Option<&'a Path>,
}

pub(crate) fn run_with_lean_env(
    program: &Path,
    args: &[&OsStr],
    directory: &Path,
    input: &[u8],
    options: &RunOptions<'_>,
    cancelled: &AtomicBool,
    env: LeanEnv<'_>,
) -> io::Result<Output> {
    let limits = options.limits;
    if !program.is_absolute()
        || !directory.is_absolute()
        || env.threads == Some(0)
        || limits.timeout.is_zero()
        || limits.output_bytes == 0
        || limits.address_space_bytes == 0
        || options.writable_binds.iter().any(|p| !p.is_absolute())
        || options.ro_binds.iter().any(|p| !p.is_absolute())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "absolute paths and positive limits required",
        ));
    }
    if let SandboxPolicy::Bubblewrap { bwrap_bin, .. } = options.sandbox {
        if !bwrap_bin.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "absolute bwrap path required",
            ));
        }
    }
    #[cfg(target_os = "linux")]
    {
        linux::run(program, args, directory, input, options, cancelled, env)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (args, input, cancelled, env);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bounded subprocess execution requires Linux",
        ))
    }
}

/// Serialize builders that mutate the same cache. Every writer must use the
/// same stable lock file in a trusted directory (never unlink a live lock).
/// Lock acquisition consumes the same end-to-end deadline as the command.
#[cfg(target_os = "linux")]
pub fn run_cache_build(
    lock_file: &Path,
    program: &Path,
    args: &[&OsStr],
    directory: &Path,
    input: &[u8],
    mut limits: Limits,
    cancelled: &AtomicBool,
) -> io::Result<Output> {
    let start = std::time::Instant::now();
    let _lock = match workspace_lock(lock_file, true, limits, cancelled)? {
        Ok(lock) => lock,
        Err(termination) => {
            return Ok(Output {
                termination,
                diagnostic: vec![],
                elapsed: start.elapsed(),
                peak_rss_kb: None,
            })
        }
    };
    limits.timeout = limits.timeout.saturating_sub(start.elapsed());
    if limits.timeout.is_zero() {
        return Ok(Output {
            termination: Termination::TimedOut,
            diagnostic: vec![],
            elapsed: start.elapsed(),
            peak_rss_kb: None,
        });
    }
    let mut output = run(program, args, directory, input, limits, cancelled)?;
    output.elapsed = start.elapsed();
    Ok(output)
}

pub mod verification;

#[cfg(target_os = "linux")]
fn workspace_lock(
    lock_file: &Path,
    write: bool,
    limits: Limits,
    cancelled: &AtomicBool,
) -> io::Result<Result<std::fs::File, Termination>> {
    use std::{
        fs::OpenOptions,
        os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
        sync::atomic::Ordering,
        thread,
        time::Instant,
    };
    if !lock_file.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "absolute cache lock path required",
        ));
    }
    let start = Instant::now();
    let mode = if write { libc::LOCK_EX } else { libc::LOCK_SH };
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(lock_file)?;
    if !lock.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "regular lock file required",
        ));
    }
    loop {
        let wait = limits.timeout.saturating_sub(start.elapsed());
        let stop = if cancelled.load(Ordering::Acquire) {
            Some(Termination::Cancelled)
        } else if wait.is_zero() {
            Some(Termination::TimedOut)
        } else {
            None
        };
        if let Some(termination) = stop {
            return Ok(Err(termination));
        }
        // SAFETY: lock owns this descriptor until run() has reaped the process group.
        if unsafe { libc::flock(lock.as_raw_fd(), mode | libc::LOCK_NB) } == 0 {
            return Ok(Ok(lock));
        }
        let error = io::Error::last_os_error();
        if !matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ) {
            return Err(error);
        }
        thread::sleep(Duration::from_millis(5).min(wait));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod workspace_tests {
    use super::*;
    use std::{sync::atomic::Ordering, thread};

    #[test]
    fn readers_pin_artifact_until_the_last_handle_drops() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("workspace.lock");
        let artifact = dir.path().join("Other.olean");
        std::fs::write(&artifact, b"original").unwrap();
        let stop = AtomicBool::new(false);
        let limits = Limits {
            timeout: Duration::from_secs(5),
            output_bytes: 4096,
            address_space_bytes: 1 << 30,
        };
        let read = || {
            workspace_lock(&lock, false, limits, &stop)
                .unwrap()
                .unwrap()
        };
        let build = |timeout| {
            run_cache_build(
                &lock,
                Path::new("/bin/sh"),
                &[
                    OsStr::new("-c"),
                    OsStr::new("printf replacement > Other.olean"),
                ],
                dir.path(),
                b"",
                Limits { timeout, ..limits },
                &stop,
            )
            .unwrap()
            .termination
        };
        let first = read();
        let pin = std::fs::read(&artifact).unwrap();
        thread::scope(|scope| {
            let second = scope.spawn(read).join().unwrap();
            drop(first);
            let blocked = scope.spawn(|| build(Duration::from_millis(100)));
            assert!(matches!(blocked.join().unwrap(), Termination::TimedOut));
            assert_eq!(std::fs::read(&artifact).unwrap(), pin);
            drop(second);
        });
        assert!(matches!(build(limits.timeout), Termination::Exited(s) if s.success()));
        let _reader = read();
        assert_eq!(std::fs::read(artifact).unwrap(), b"replacement");
    }

    #[test]
    fn shared_readers_exclude_writers_and_release_after_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("workspace.lock");
        let stop = AtomicBool::new(false);
        let lock = |write| {
            workspace_lock(
                &file,
                write,
                Limits {
                    timeout: Duration::from_millis(100),
                    output_bytes: 4096,
                    address_space_bytes: 1 << 30,
                },
                &stop,
            )
            .unwrap()
        };
        let first = lock(false).unwrap();
        let second = thread::scope(|scope| scope.spawn(|| lock(false).unwrap()).join().unwrap());
        assert!(matches!(lock(true), Err(Termination::TimedOut)));
        drop(first);
        assert!(matches!(lock(true), Err(Termination::TimedOut)));
        drop(second);
        let writer = lock(true).unwrap();
        assert!(matches!(lock(false), Err(Termination::TimedOut)));
        assert!(matches!(lock(true), Err(Termination::TimedOut)));
        drop(writer);
        let reader = lock(false).unwrap();
        stop.store(true, Ordering::Release);
        assert!(matches!(lock(true), Err(Termination::Cancelled)));
        stop.store(false, Ordering::Release);
        drop(lock(false).unwrap());
        drop(reader);
        drop(lock(true).unwrap());
    }
}

#[cfg(test)]
mod sandbox_tests {
    use super::*;

    #[test]
    fn external_isolation_detection_matches_container_and_systemd_contracts() {
        let docker_hardened = concat!(
            "Name:\tpm-worker\n",
            "NoNewPrivs:\t1\n",
            "CapEff:\t0000000000000000\n",
            "CapBnd:\t00000000a80425fb\n",
        );
        assert!(parse_external_isolation_status(docker_hardened, true));
        assert!(!parse_external_isolation_status(docker_hardened, false));

        let systemd_hardened = concat!(
            "Name:\tpm-worker\n",
            "NoNewPrivs:\t1\n",
            "CapEff:\t0000000000000000\n",
            "CapBnd:\t0000000000000000\n",
        );
        assert!(parse_external_isolation_status(systemd_hardened, false));
        assert!(parse_external_isolation_status(systemd_hardened, true));

        let unhardened_host = concat!(
            "Name:\tpm-worker\n",
            "NoNewPrivs:\t0\n",
            "CapEff:\t0000000000000000\n",
            "CapBnd:\t0000000000000000\n",
        );
        assert!(!parse_external_isolation_status(unhardened_host, false));
        assert!(!parse_external_isolation_status(unhardened_host, true));

        let privileged_container = concat!(
            "Name:\tpm-worker\n",
            "NoNewPrivs:\t1\n",
            "CapEff:\t0000000000000001\n",
            "CapBnd:\t0000000000000000\n",
        );
        assert!(!parse_external_isolation_status(privileged_container, true));
    }
}
