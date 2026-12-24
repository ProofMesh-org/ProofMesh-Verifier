//! Local subprocess execution for trusted compiler invocations. No network or Host policy.
use std::{
    ffi::OsStr, io, path::Path, process::ExitStatus, sync::atomic::AtomicBool, time::Duration,
};

mod baseline;
pub use baseline::{run_baseline_probe, TrustedBaseline};
pub mod capacity;
#[cfg(target_os = "linux")]
pub mod certificate;
#[cfg(target_os = "linux")]
pub mod closure;
pub mod guard;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub mod overlay;
#[cfg(target_os = "linux")]
pub mod preflight;
mod probe;
pub mod resources;
mod scope;
pub mod settings;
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
    run_with_path(program, args, directory, input, limits, cancelled, None)
}

fn run_with_path(
    program: &Path,
    args: &[&OsStr],
    directory: &Path,
    input: &[u8],
    limits: Limits,
    cancelled: &AtomicBool,
    lean_path: Option<&OsStr>,
) -> io::Result<Output> {
    run_with_lean_env(
        program,
        args,
        directory,
        input,
        limits,
        cancelled,
        LeanEnv {
            path: lean_path,
            sysroot: None,
        },
    )
}

/// Explicit allowlist, independent of the service process environment.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct LeanEnv<'a> {
    path: Option<&'a OsStr>,
    sysroot: Option<&'a Path>,
}

fn run_with_lean_env(
    program: &Path,
    args: &[&OsStr],
    directory: &Path,
    input: &[u8],
    limits: Limits,
    cancelled: &AtomicBool,
    env: LeanEnv<'_>,
) -> io::Result<Output> {
    if !program.is_absolute()
        || !directory.is_absolute()
        || limits.timeout.is_zero()
        || limits.output_bytes == 0
        || limits.address_space_bytes == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "absolute paths and positive limits required",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        linux::run(program, args, directory, input, limits, cancelled, env)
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
            })
        }
    };
    limits.timeout = limits.timeout.saturating_sub(start.elapsed());
    if limits.timeout.is_zero() {
        return Ok(Output {
            termination: Termination::TimedOut,
            diagnostic: vec![],
            elapsed: start.elapsed(),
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
