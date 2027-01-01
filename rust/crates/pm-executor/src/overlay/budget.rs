use super::Result;
use crate::{verification::Verifier, workspace_lock, Limits, Termination};
use pm_verifier_domain::ExecutionClass::{EnvFault, ResourceLimit, Transport};
use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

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
                threads: Some(self.v.threads),
                path,
                sysroot: None,
                probe_exe: None,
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
                threads: Some(self.v.threads),
                path,
                sysroot: None,
                probe_exe: None,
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
            Termination::Exited(status)
                if crate::thread_budget::exhausted(&status, &out.diagnostic) =>
            {
                Err(ResourceLimit)
            }
            _ => Err(EnvFault),
        }
    }
}
