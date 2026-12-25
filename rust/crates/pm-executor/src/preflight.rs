//! Local L2 adapter for a separately admitted, isolated heavy environment.
use crate::{verification::Module, Limits, RunOptions, SandboxPolicy, Termination};
use pm_verifier_domain::ExecutionClass::{self, EnvFault, ResourceLimit, Transport};
use std::{ffi::OsStr, fs, path::Path, sync::atomic::AtomicBool, time::Duration};

/// Both paths are deployment configuration. Never take these from job input.
#[derive(Clone, Copy)]
pub struct Toolkit<'a> {
    pub executable: &'a Path,
    pub repository: &'a Path,
}

pub(crate) fn valid_target(name: &str) -> bool {
    let mut parts = name.split('.');
    parts.next() == Some("Conjectures")
        && (0..2).all(|_| {
            parts.next().is_some_and(|s| {
                s.starts_with(|c: char| c.is_ascii_uppercase())
                    && s.bytes().all(|c| c.is_ascii_alphanumeric())
            })
        })
        && parts.next().is_none()
        && name.len() <= 512
}
impl Toolkit<'_> {
    pub(crate) fn check(
        &self,
        module: &Module<'_>,
        target: &str,
        mut limits: Limits,
        sandbox: &SandboxPolicy,
        stop: &AtomicBool,
    ) -> Result<usize, ExecutionClass> {
        if !valid_target(target)
            || !self.executable.is_absolute()
            || !self.executable.is_file()
            || !self.repository.is_absolute()
            || !self.repository.is_dir()
        {
            return Err(EnvFault);
        }
        let imports = module
            .allowed_imports
            .iter()
            .filter(|s| s.starts_with("Conjectures."))
            .collect::<Vec<_>>();
        if imports.len() > crate::guard::MAX_COMMUNITY_IMPORTS
            || imports.iter().any(|s| !valid_target(s))
        {
            return Err(EnvFault);
        }
        let imports = imports
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let relative = format!("lean/{}.lean", target.replace('.', "/"));
        let tmp = tempfile::tempdir().map_err(|_| EnvFault)?;
        let path = tmp.path().join("Proof.lean");
        fs::write(&path, module.source).map_err(|_| EnvFault)?;
        let args = [
            path.as_os_str(),
            OsStr::new("--repo"),
            self.repository.as_os_str(),
            OsStr::new("--module"),
            OsStr::new(target),
            OsStr::new("--rel-path"),
            OsStr::new(&relative),
            OsStr::new("--community-imports"),
            OsStr::new(&imports),
        ];
        limits.timeout = limits.timeout.min(Duration::from_secs(120));
        if limits.timeout.is_zero() {
            return Err(ResourceLimit);
        }
        let out = crate::run_with_options(
            self.executable,
            &args,
            tmp.path(),
            b"",
            &RunOptions {
                limits,
                sandbox,
                readonly_stdin: false,
                writable_binds: &[tmp.path()],
                ro_binds: &[self.repository],
            },
            stop,
        )
        .map_err(|_| EnvFault)?;
        match out.termination {
            Termination::Cancelled => Err(Transport),
            Termination::TimedOut | Termination::OutputLimit => Err(ResourceLimit),
            Termination::Exited(status) if status.success() => Ok(out.diagnostic.len()),
            _ => Err(EnvFault),
        }
    }
}
