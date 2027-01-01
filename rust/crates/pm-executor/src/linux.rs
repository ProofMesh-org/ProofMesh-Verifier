mod peak;

use super::{Output, RunOptions, SandboxPolicy, Termination};
use std::{
    ffi::{OsStr, OsString},
    io::{self, Read, Seek, Write},
    os::{
        fd::AsRawFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

// Keep the leader unreaped until the entire group has been signalled. Reaping
// the leader first would permit its numerical PID to be reused by another job.
struct Job(Option<Child>);
impl Job {
    fn exited(&self) -> io::Result<bool> {
        let pid = self.0.as_ref().unwrap().id();
        // SAFETY: waitid initializes `info` on success. Zero initialization also
        // handles WNOHANG returning without a waitable child.
        unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            if libc::waitid(
                libc::P_PID,
                pid,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(info.si_pid() != 0)
        }
    }
    fn finish(&mut self) -> io::Result<(ExitStatus, Option<u64>)> {
        let child = self.0.as_mut().unwrap();
        let pid = child.id() as libc::pid_t;
        // SAFETY: process_group(0) created a new group led by this owned child.
        if unsafe { libc::kill(-pid, libc::SIGKILL) } < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ESRCH) {
                return Err(err);
            }
        }
        let mut raw_status: libc::c_int = 0;
        let mut rusage: libc::rusage = unsafe { std::mem::zeroed() };
        let waited = loop {
            // SAFETY: pid is the owned child process and pointers are valid.
            let rc = unsafe { libc::wait4(pid, &mut raw_status, 0, &mut rusage) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            break rc;
        };
        self.0.take();
        let status = ExitStatus::from_raw(raw_status);
        let peak_rss_kb =
            (waited == pid && rusage.ru_maxrss > 0).then_some(rusage.ru_maxrss as u64);
        Ok((status, peak_rss_kb))
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        if self.0.is_some() {
            let _ = self.finish();
        }
    }
}

pub(super) fn build_bwrap_args(
    program: &Path,
    args: &[&OsStr],
    directory: &Path,
    writable_binds: &[&Path],
    ro_binds: &[&Path],
    env: super::LeanEnv<'_>,
) -> Vec<OsString> {
    let mut argv: Vec<OsString> = vec![
        OsString::from("--unshare-user"),
        OsString::from("--unshare-net"),
        OsString::from("--unshare-pid"),
        OsString::from("--unshare-ipc"),
        OsString::from("--unshare-uts"),
        OsString::from("--new-session"),
        OsString::from("--die-with-parent"),
        OsString::from("--cap-drop"),
        OsString::from("ALL"),
        OsString::from("--ro-bind"),
        OsString::from("/"),
        OsString::from("/"),
        OsString::from("--dev"),
        OsString::from("/dev"),
        OsString::from("--proc"),
        OsString::from("/proc"),
        OsString::from("--tmpfs"),
        OsString::from("/tmp"),
    ];
    let is_writable_covered = |p: &Path| writable_binds.iter().any(|w| p.starts_with(w));
    let mut seen_ro_tmp: Vec<PathBuf> = Vec::new();
    let mut push_ro_tmp = |p: &Path| {
        if p.starts_with("/tmp")
            && !is_writable_covered(p)
            && !seen_ro_tmp.iter().any(|existing| p.starts_with(existing))
        {
            seen_ro_tmp.push(p.to_path_buf());
            argv.push(OsString::from("--ro-bind"));
            argv.push(p.as_os_str().to_os_string());
            argv.push(p.as_os_str().to_os_string());
        }
    };
    push_ro_tmp(directory);
    for &ro in ro_binds {
        push_ro_tmp(ro);
    }
    if let Some(root) = env.sysroot {
        push_ro_tmp(root);
    }
    if !program.starts_with(directory) && !ro_binds.iter().any(|r| program.starts_with(r)) {
        push_ro_tmp(program);
    }
    for &w in writable_binds {
        argv.push(OsString::from("--bind"));
        argv.push(w.as_os_str().to_os_string());
        argv.push(w.as_os_str().to_os_string());
    }
    argv.push(OsString::from("--chdir"));
    argv.push(directory.as_os_str().to_os_string());
    argv.push(OsString::from("--clearenv"));
    if let Some(path) = env.path {
        argv.push(OsString::from("--setenv"));
        argv.push(OsString::from("LEAN_PATH"));
        argv.push(path.to_os_string());
    }
    if let Some(root) = env.sysroot {
        argv.push(OsString::from("--setenv"));
        argv.push(OsString::from("LEAN_SYSROOT"));
        argv.push(root.as_os_str().to_os_string());
    }
    if let Some(threads) = env.threads {
        argv.push(OsString::from("--setenv"));
        argv.push(OsString::from("LEAN_NUM_THREADS"));
        argv.push(OsString::from(threads.to_string()));
    }
    argv.push(OsString::from("--"));
    argv.push(program.as_os_str().to_os_string());
    for &arg in args {
        argv.push(arg.to_os_string());
    }
    argv
}

pub(super) fn probe_bwrap(bwrap_bin: &Path) -> Result<(), String> {
    if !bwrap_bin.is_absolute() {
        return Err("bwrap path must be absolute".into());
    }
    let true_bin = if Path::new("/bin/true").is_file() {
        "/bin/true"
    } else if Path::new("/usr/bin/true").is_file() {
        "/usr/bin/true"
    } else {
        return Err("missing /bin/true for bwrap probe".into());
    };
    let mut cmd = Command::new(bwrap_bin);
    cmd.env_clear()
        .args([
            "--unshare-user",
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--new-session",
            "--die-with-parent",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--clearenv",
            "--",
            true_bin,
        ])
        .stdin(Stdio::null());
    let out = cmd
        .output()
        .map_err(|e| format!("failed to spawn {}: {e}", bwrap_bin.display()))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    let apparmor_restricted =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .ok()
            .is_some_and(|v| v.trim() == "1");
    if apparmor_restricted {
        Err(format!(
            concat!(
                "bwrap failed ({}; stderr: {}); Ubuntu 24.04 AppArmor ",
                "kernel.apparmor_restrict_unprivileged_userns=1 may restrict ",
                "unprivileged user namespaces — add an AppArmor profile for ",
                "bwrap or run inside an isolated container/systemd unit",
            ),
            out.status, stderr
        ))
    } else {
        Err(format!(
            "bwrap probe failed ({}; stderr: {})",
            out.status, stderr
        ))
    }
}

pub(super) fn run(
    program: &Path,
    args: &[&OsStr],
    directory: &Path,
    input: &[u8],
    options: &RunOptions<'_>,
    cancelled: &AtomicBool,
    env: super::LeanEnv<'_>,
) -> io::Result<Output> {
    let limits = options.limits;
    let start = Instant::now();
    let mut diagnostic = Vec::new();
    if cancelled.load(Ordering::Acquire) {
        return Ok(Output {
            termination: Termination::Cancelled,
            diagnostic,
            elapsed: start.elapsed(),
            peak_rss_kb: None,
        });
    }
    let mut source = tempfile::tempfile()?;
    source.write_all(input)?;
    source.rewind()?;
    let (mut reader, writer) = io::pipe()?;
    // SAFETY: reader owns this newly created pipe end. Changing its file
    // status flags does not change the blocking mode of the write end.
    let fd = reader.as_raw_fd();
    if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let probe_exe = env.probe_exe;
    let mut command = match options.sandbox {
        SandboxPolicy::Direct { .. } => {
            let mut cmd = Command::new(program);
            cmd.args(args).env_clear().current_dir(directory);
            if let Some(threads) = env.threads {
                cmd.env("LEAN_NUM_THREADS", threads.to_string());
            }
            if let Some(path) = env.path {
                cmd.env("LEAN_PATH", path);
            }
            if let Some(root) = env.sysroot {
                cmd.env("LEAN_SYSROOT", root);
            }
            cmd
        }
        SandboxPolicy::Bubblewrap { bwrap_bin, .. } => {
            let bwrap_args = build_bwrap_args(
                program,
                args,
                directory,
                options.writable_binds,
                options.ro_binds,
                env,
            );
            let mut cmd = Command::new(bwrap_bin);
            cmd.args(&bwrap_args).env_clear();
            cmd
        }
    };
    command
        .stdin(source)
        .stdout(writer.try_clone()?)
        .stderr(writer)
        .process_group(0);

    let address_space_bytes = limits.address_space_bytes;
    let direct_sandbox = matches!(options.sandbox, SandboxPolicy::Direct { .. });
    let apply_fsize_zero = options.readonly_stdin && direct_sandbox;
    // SAFETY: the post-fork closure calls only async-signal-safe syscalls
    // (`prctl`, `getrlimit`, `setrlimit`) and records errno on failure before exec.
    // `PR_SET_NO_NEW_PRIVS` is applied only in `Direct` mode so `execve(bwrap)`
    // can perform Ubuntu 24.04 AppArmor `bwrap` profile or setuid transitions;
    // `bwrap` itself sets `PR_SET_NO_NEW_PRIVS=1` and `--cap-drop ALL` before
    // exec'ing the sandboxed target.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            if direct_sandbox
                && libc::prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &zero) < 0 {
                return Err(io::Error::last_os_error());
            }
            if apply_fsize_zero && libc::setrlimit(libc::RLIMIT_FSIZE, &zero) < 0 {
                return Err(io::Error::last_os_error());
            }
            if address_space_bytes != crate::UNLIMITED_ADDRESS_SPACE {
                let mut current = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(libc::RLIMIT_AS, &mut current) < 0 {
                    return Err(io::Error::last_os_error());
                }
                let capped = current.rlim_max.min(address_space_bytes);
                let limit = libc::rlimit {
                    rlim_cur: capped,
                    rlim_max: capped,
                };
                if libc::setrlimit(libc::RLIMIT_AS, &limit) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let child = command.spawn()?;
    let pid = child.id();
    let mut job = Job(Some(child));
    let mut probe_peak = probe_exe.map(|exe| peak::ProbePeak::new(pid, exe));
    drop(command);
    let mut bytes = [0u8; 8192];
    let mut read_chunk = || -> io::Result<Option<bool>> {
        match reader.read(&mut bytes) {
            Ok(0) => Ok(None),
            Ok(n) => {
                let keep = n.min(limits.output_bytes - diagnostic.len());
                diagnostic.extend_from_slice(&bytes[..keep]);
                Ok(Some(keep < n))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(Some(false)),
            Err(e) => Err(e),
        }
    };
    let mut peak_rss_kb: Option<u64> = None;
    let termination = loop {
        if cancelled.load(Ordering::Acquire) {
            break Termination::Cancelled;
        }
        if start.elapsed() >= limits.timeout {
            break Termination::TimedOut;
        }
        let read = read_chunk()?;
        if read == Some(true) {
            break Termination::OutputLimit;
        }
        match job.exited() {
            Ok(true) => {
                let (status, rss) = job.finish()?;
                peak_rss_kb = rss;
                let mut result = Termination::Exited(status);
                while let Some(overflow) = read_chunk()? {
                    if overflow {
                        result = Termination::OutputLimit;
                        break;
                    }
                }
                break result;
            }
            Ok(false) => {
                if let Some(peak) = &mut probe_peak {
                    peak.poll();
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.raw_os_error() == Some(libc::ECHILD) => {
                job.0.take();
                return Err(e);
            }
            Err(e) => return Err(e),
        }
        if read.is_none() {
            thread::sleep(
                Duration::from_millis(5).min(limits.timeout.saturating_sub(start.elapsed())),
            );
        }
    };
    if job.0.is_some() {
        // Cancellation, timeout and output overflow all kill the process
        // group. Read the last available high-water mark before doing so.
        if let Some(peak) = &mut probe_peak {
            peak.sample();
        }
        let (_, rss) = job.finish()?;
        peak_rss_kb = rss;
    }
    // wait4 measures the wrapper in this case. Never substitute its RSS
    // when procfs was unavailable or the probe exited between samples.
    if let Some(peak) = probe_peak {
        peak_rss_kb = peak.kib();
    }
    Ok(Output {
        termination,
        diagnostic,
        elapsed: start.elapsed(),
        peak_rss_kb,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LeanEnv, Limits, UNLIMITED_ADDRESS_SPACE};

    #[test]
    fn bwrap_args_enforce_isolation_and_explicit_writable_binds() {
        let ro_argv = build_bwrap_args(
            Path::new("/opt/lean/bin/lean"),
            &[OsStr::new("--stdin")],
            Path::new("/project"),
            &[],
            &[],
            LeanEnv {
                path: Some(OsStr::new("/a:/b")),
                threads: Some(3),
                sysroot: Some(Path::new("/opt/lean")),
                probe_exe: None,
            },
        );
        let ro_strs: Vec<&str> = ro_argv.iter().map(|s| s.to_str().unwrap()).collect();
        for flag in [
            "--unshare-user",
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--new-session",
            "--die-with-parent",
            "--clearenv",
        ] {
            assert!(ro_strs.contains(&flag), "missing {flag} in {ro_strs:?}");
        }
        assert!(ro_strs.windows(2).any(|w| w == ["--cap-drop", "ALL"]));
        assert!(ro_strs.windows(3).any(|w| w == ["--ro-bind", "/", "/"]));
        assert!(ro_strs.windows(2).any(|w| w == ["--dev", "/dev"]));
        assert!(ro_strs.windows(2).any(|w| w == ["--proc", "/proc"]));
        assert!(ro_strs.windows(2).any(|w| w == ["--tmpfs", "/tmp"]));
        assert!(ro_strs.windows(2).any(|w| w == ["--chdir", "/project"]));
        assert!(ro_strs
            .windows(3)
            .any(|w| w == ["--setenv", "LEAN_PATH", "/a:/b"]));
        assert!(ro_strs
            .windows(3)
            .any(|w| w == ["--setenv", "LEAN_SYSROOT", "/opt/lean"]));
        assert!(ro_strs
            .windows(3)
            .any(|w| w == ["--setenv", "LEAN_NUM_THREADS", "3"]));
        assert!(
            !ro_strs.contains(&"--bind"),
            "read-only probe must not bind writable paths: {ro_strs:?}"
        );
        assert!(ro_strs
            .windows(3)
            .any(|w| w == ["--", "/opt/lean/bin/lean", "--stdin"]));

        let rw_argv = build_bwrap_args(
            Path::new("/opt/lean/bin/lake"),
            &[OsStr::new("build"), OsStr::new("+Foo:olean")],
            Path::new("/project"),
            &[Path::new("/project")],
            &[],
            LeanEnv::default(),
        );
        let rw_strs: Vec<&str> = rw_argv.iter().map(|s| s.to_str().unwrap()).collect();
        assert!(rw_strs
            .windows(3)
            .any(|w| w == ["--bind", "/project", "/project"]));
    }

    #[test]
    fn probe_bwrap_rejects_relative_path() {
        assert!(probe_bwrap(Path::new("bwrap")).is_err());
    }

    #[test]
    fn direct_pre_exec_sets_no_new_privs_rlimit_core_and_optional_fsize_zero() {
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            timeout: Duration::from_secs(5),
            output_bytes: 4096,
            address_space_bytes: UNLIMITED_ADDRESS_SPACE,
        };
        let cancel = AtomicBool::new(false);
        let sandbox = SandboxPolicy::Direct {
            readonly_stdin: true,
        };
        let script = concat!(
            "while IFS= read -r l; do ",
            "case \"$l\" in NoNewPrivs:*) echo \"$l\" ;; esac; ",
            "done < /proc/self/status; ",
            "echo \"core=$(ulimit -c)\"; ",
            "echo \"fsize=$(ulimit -f)\"",
        );
        let out = crate::run_with_options(
            Path::new("/bin/sh"),
            &[OsStr::new("-c"), OsStr::new(script)],
            dir.path(),
            b"",
            &RunOptions {
                limits,
                sandbox: &sandbox,
                readonly_stdin: true,
                writable_binds: &[],
                ro_binds: &[],
            },
            &cancel,
        )
        .unwrap();
        assert!(matches!(out.termination, Termination::Exited(s) if s.success()));
        let text = String::from_utf8(out.diagnostic).unwrap();
        assert!(text.contains("NoNewPrivs:\t1"), "{text}");
        assert!(text.contains("core=0"), "{text}");
        assert!(text.contains("fsize=0"), "{text}");

        // With readonly_stdin=true (RLIMIT_FSIZE=0), non-empty file writes fail.
        let blocked = crate::run_with_options(
            Path::new("/bin/sh"),
            &[OsStr::new("-c"), OsStr::new("echo blocked > blocked.out")],
            dir.path(),
            b"",
            &RunOptions {
                limits,
                sandbox: &sandbox,
                readonly_stdin: true,
                writable_binds: &[],
                ro_binds: &[],
            },
            &cancel,
        )
        .unwrap();
        assert!(matches!(blocked.termination, Termination::Exited(s) if !s.success()));

        // With readonly_stdin=false (build/lake mode), file writes succeed.
        let rw_out = crate::run_with_options(
            Path::new("/bin/sh"),
            &[OsStr::new("-c"), OsStr::new("echo ok > probe.out")],
            dir.path(),
            b"",
            &RunOptions {
                limits,
                sandbox: &sandbox,
                readonly_stdin: false,
                writable_binds: &[dir.path()],
                ro_binds: &[],
            },
            &cancel,
        )
        .unwrap();
        assert!(matches!(rw_out.termination, Termination::Exited(s) if s.success()));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("probe.out")).unwrap(),
            "ok\n"
        );
    }
}
