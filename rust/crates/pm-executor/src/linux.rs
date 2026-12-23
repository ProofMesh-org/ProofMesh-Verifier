use super::{Limits, Output, Termination};
use std::{
    ffi::OsStr,
    io::{self, Read, Seek, Write},
    os::{fd::AsRawFd, unix::process::CommandExt},
    path::Path,
    process::{Child, Command, ExitStatus},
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
    fn finish(&mut self) -> io::Result<ExitStatus> {
        let child = self.0.as_mut().unwrap();
        // SAFETY: process_group(0) created a new group led by this owned child.
        if unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) } < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ESRCH) {
                return Err(err);
            }
        }
        let status = child.wait()?;
        self.0.take();
        Ok(status)
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        if self.0.is_some() {
            let _ = self.finish();
        }
    }
}

pub(super) fn run(
    program: &Path,
    args: &[&OsStr],
    directory: &Path,
    input: &[u8],
    limits: Limits,
    cancelled: &AtomicBool,
    env: super::LeanEnv<'_>,
) -> io::Result<Output> {
    let start = Instant::now();
    let mut diagnostic = Vec::new();
    if cancelled.load(Ordering::Acquire) {
        return Ok(Output {
            termination: Termination::Cancelled,
            diagnostic,
            elapsed: start.elapsed(),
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
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .current_dir(directory)
        .stdin(source)
        .stdout(writer.try_clone()?)
        .stderr(writer)
        .process_group(0);
    if let Some(path) = env.path {
        command.env("LEAN_PATH", path);
    }
    if let Some(root) = env.sysroot {
        command.env("LEAN_SYSROOT", root);
    }
    if limits.address_space_bytes != crate::UNLIMITED_ADDRESS_SPACE {
        // SAFETY: the post-fork closure only uses the async-signal-safe setrlimit
        // syscall and records errno on failure, before any user code is executed.
        unsafe {
            command.pre_exec(move || {
                let mut current = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(libc::RLIMIT_AS, &mut current) < 0 {
                    return Err(io::Error::last_os_error());
                }
                let capped = current.rlim_max.min(limits.address_space_bytes);
                let limit = libc::rlimit {
                    rlim_cur: capped,
                    rlim_max: capped,
                };
                if libc::setrlimit(libc::RLIMIT_AS, &limit) < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        }
    }
    let mut job = Job(Some(command.spawn()?));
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
                let status = job.finish()?;
                let mut result = Termination::Exited(status);
                while let Some(overflow) = read_chunk()? {
                    if overflow {
                        result = Termination::OutputLimit;
                        break;
                    }
                }
                break result;
            }
            Ok(false) => {}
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
        job.finish()?;
    }
    Ok(Output {
        termination,
        diagnostic,
        elapsed: start.elapsed(),
    })
}
