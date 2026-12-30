use super::{PrewarmSession, SessionError, SpawnSpec};
use crate::prewarm::protocol::{
    encode_verify_request, max_response_frame_bytes, parse_ready_banner, parse_verify_response,
    ReadyBanner, VerifyRequest, VerifyResponse, MAX_READY_BANNER_BYTES,
};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub(super) struct LinuxProcessSession {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    read_buf: Vec<u8>,
    banner: ReadyBanner,
}

impl LinuxProcessSession {
    pub(super) fn spawn(
        spec: &SpawnSpec<'_>,
        cancelled: &AtomicBool,
    ) -> Result<Self, SessionError> {
        if cancelled.load(Ordering::Acquire) {
            return Err(SessionError::Cancelled);
        }
        let mut cmd = Command::new(spec.supervisor_bin);
        cmd.env_clear()
            .current_dir(spec.directory)
            // Enforce `#57` Gate 1: parent must stay single-threaded during importModules.
            .env("LEAN_NUM_THREADS", "0")
            .env("PM_PREWARM_TOOLCHAIN", &spec.pin.lean_toolchain)
            .env("PM_PREWARM_MANIFEST_SHA256", &spec.pin.lake_manifest_sha256)
            .env("PM_PREWARM_REVISION", &spec.pin.project_revision)
            .env("PM_PREWARM_IMPORTS", spec.pin.prewarm_imports.join(","))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        if let Some(lp) = spec.lean_path {
            cmd.env("LEAN_PATH", lp);
        }
        // SAFETY: async-signal-safe syscalls only before exec.
        unsafe {
            cmd.pre_exec(|| {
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
                if libc::prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                ) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::prctl(
                    libc::PR_SET_DUMPABLE,
                    0 as libc::c_ulong,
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
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| SessionError::Broken(format!("spawn prewarm supervisor: {e}")))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        if let Some(ref inp) = stdin {
            let fd = inp.as_raw_fd();
            // SAFETY: newly created pipe write end owned by this session.
            if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
                kill_group(&mut child);
                return Err(SessionError::Broken(format!(
                    "set prewarm stdin nonblocking: {}",
                    io::Error::last_os_error()
                )));
            }
        }
        if let Some(ref out) = stdout {
            let fd = out.as_raw_fd();
            // SAFETY: newly created pipe read end owned by this session.
            if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
                kill_group(&mut child);
                return Err(SessionError::Broken(format!(
                    "set prewarm stdout nonblocking: {}",
                    io::Error::last_os_error()
                )));
            }
        }

        let mut session = Self {
            child: Some(child),
            stdin,
            stdout,
            read_buf: Vec::new(),
            banner: ReadyBanner {
                lean_version: String::new(),
                lean_toolchain: String::new(),
                lake_manifest_sha256: String::new(),
                project_revision: String::new(),
                prewarm_imports: Vec::new(),
                parent_pid: 0,
                parent_threads: 0,
            },
        };

        let deadline = Instant::now() + spec.startup_timeout;
        let line = match session.read_line_bounded(MAX_READY_BANNER_BYTES, deadline, cancelled) {
            Ok(l) => l,
            Err(e) => {
                session.terminate();
                return Err(e);
            }
        };
        match parse_ready_banner(&line) {
            Ok(banner) => {
                session.banner = banner;
                Ok(session)
            }
            Err(e) => {
                session.terminate();
                Err(SessionError::Broken(e))
            }
        }
    }

    fn read_line_bounded(
        &mut self,
        max_bytes: usize,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<String, SessionError> {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(nl) = self.read_buf.iter().position(|&b| b == b'\n') {
                let line_bytes: Vec<u8> = self.read_buf.drain(..=nl).collect();
                return String::from_utf8(line_bytes)
                    .map_err(|_| SessionError::Broken("non-UTF-8 prewarm IPC frame".into()));
            }
            if self.read_buf.len() >= max_bytes {
                return Err(SessionError::Broken(
                    "prewarm supervisor IPC frame exceeded size limit".into(),
                ));
            }
            if cancelled.load(Ordering::Acquire) {
                return Err(SessionError::Cancelled);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(SessionError::TimedOut);
            }
            let Some(ref mut out) = self.stdout else {
                return Err(SessionError::Broken("prewarm stdout closed".into()));
            };
            match out.read(&mut chunk) {
                Ok(0) => {
                    return Err(SessionError::Broken(
                        "prewarm supervisor exited unexpectedly".into(),
                    ));
                }
                Ok(n) => {
                    let space = max_bytes.saturating_sub(self.read_buf.len());
                    self.read_buf.extend_from_slice(&chunk[..n.min(space)]);
                    if n > space && !self.read_buf.contains(&b'\n') {
                        return Err(SessionError::Broken(
                            "prewarm supervisor IPC frame exceeded size limit".into(),
                        ));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5).min(remaining));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(SessionError::Broken(format!(
                        "read prewarm supervisor stdout: {e}"
                    )));
                }
            }
        }
    }
    fn write_all_bounded(
        &mut self,
        data: &[u8],
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<(), SessionError> {
        let mut written = 0usize;
        while written < data.len() {
            if cancelled.load(Ordering::Acquire) {
                return Err(SessionError::Cancelled);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(SessionError::TimedOut);
            }
            let Some(ref mut stdin) = self.stdin else {
                return Err(SessionError::Broken("prewarm stdin closed".into()));
            };
            match stdin.write(&data[written..]) {
                Ok(0) => {
                    return Err(SessionError::Broken("prewarm stdin closed".into()));
                }
                Ok(n) => {
                    written += n;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5).min(remaining));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(SessionError::Broken(format!("write prewarm request: {e}")));
                }
            }
        }
        Ok(())
    }
}

impl PrewarmSession for LinuxProcessSession {
    fn ready_banner(&self) -> &ReadyBanner {
        &self.banner
    }

    fn execute(
        &mut self,
        req: &VerifyRequest,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<VerifyResponse, SessionError> {
        let encoded = encode_verify_request(req);
        self.write_all_bounded(encoded.as_bytes(), deadline, cancelled)?;

        let max_bytes = max_response_frame_bytes(req.output_bytes);
        let line = self.read_line_bounded(max_bytes, deadline, cancelled)?;
        parse_verify_response(&line).map_err(SessionError::Broken)
    }

    fn terminate(&mut self) {
        self.stdin.take();
        self.stdout.take();
        if let Some(mut child) = self.child.take() {
            kill_group(&mut child);
        }
    }
}

impl Drop for LinuxProcessSession {
    fn drop(&mut self) {
        self.terminate();
    }
}

fn kill_group(child: &mut Child) {
    let pid = child.id() as libc::pid_t;
    // SAFETY: child leads its own process group created via process_group(0).
    unsafe {
        let _ = libc::kill(-pid, libc::SIGKILL);
    }
    let _ = child.wait();
}
