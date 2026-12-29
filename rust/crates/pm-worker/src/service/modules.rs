//! Operator-selected modules measured in the pinned local Lean environment.
use super::{
    plan::{LocalLeanConfig, MATHLIB_LEAN_MEMORY_MB},
    ServiceError,
};
use pm_executor::{verification::Verifier, Limits, SandboxPolicy, TrustedBaseline};
use pm_verifier_contract::lean::valid_module_name;
use pm_verifier_domain::ExecutionClass;
use std::{
    collections::BTreeSet,
    path::Path,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

const MAX_MODULES: usize = 128;
const MAX_HEADER_BYTES: usize = 8192;
const TOTAL_PROBE_TIME: Duration = Duration::from_secs(120);
const PROBE_TIME: Duration = Duration::from_secs(30);

pub(super) fn needs_mathlib(name: &str) -> bool {
    pm_executor::settings::needs_mathlib("", &[name.to_owned()], true)
}

pub(super) fn parse(raw: Option<&str>) -> Result<BTreeSet<String>, ServiceError> {
    let Some(raw) = raw.filter(|s| !s.trim().is_empty()) else {
        return Ok(BTreeSet::new());
    };
    let mut modules = BTreeSet::new();
    for name in raw.split(',').map(str::trim) {
        if !valid_module_name(name)
            || modules.len() >= MAX_MODULES
            || !modules.insert(name.to_owned())
        {
            return Err(ServiceError::Config("invalid PM_VERIFY_LEAN_MODULES"));
        }
    }
    if header(&modules).len() > MAX_HEADER_BYTES {
        return Err(ServiceError::Config("PM_VERIFY_LEAN_MODULES too large"));
    }
    Ok(modules)
}

pub(super) fn header(modules: &BTreeSet<String>) -> String {
    modules
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Default)]
pub(super) struct Measurement {
    pub(super) verified: BTreeSet<String>,
    pub(super) retry: Vec<String>,
}

#[cfg(test)]
pub(super) fn measure(
    local: &LocalLeanConfig,
    configured: &[String],
    stop: &AtomicBool,
) -> Measurement {
    measure_with_options(local, configured, None, &SandboxPolicy::default(), stop)
}

pub(super) fn measure_with_options(
    local: &LocalLeanConfig,
    configured: &[String],
    workspace_lock: Option<&Path>,
    sandbox: &SandboxPolicy,
    stop: &AtomicBool,
) -> Measurement {
    let baseline = TrustedBaseline {
        lean_toolchain: &local.toolchain,
        lake_manifest_sha256: &local.manifest_sha256,
        project_revision: &local.revision,
    };
    if baseline.validate_deployed(&local.directory).is_err() {
        return Measurement::default();
    }
    let start = Instant::now();

    let default_lock = local.directory.join(".workspace.lock");
    let lock = workspace_lock.unwrap_or(&default_lock);
    let mut result = Measurement::default();
    for (index, name) in configured.iter().enumerate() {
        if stop.load(std::sync::atomic::Ordering::Acquire) {
            break;
        }
        if local.memory_explicit && local.memory_mb < MATHLIB_LEAN_MEMORY_MB && needs_mathlib(name)
        {
            continue;
        }
        let timeout = PROBE_TIME.min(TOTAL_PROBE_TIME.saturating_sub(start.elapsed()));
        if timeout.is_zero() {
            // Untested names go first next tick, even if earlier imports
            // repeatedly consume their entire individual deadline.
            result
                .retry
                .splice(..0, configured[index..].iter().cloned());
            break;
        }
        let verifier = Verifier {
            lean: &local.lean,
            lake: local.lake.as_deref(),
            directory: &local.directory,
            workspace_lock: lock,
            baseline,
            memory_mb: if needs_mathlib(name) {
                local.memory_mb.max(MATHLIB_LEAN_MEMORY_MB)
            } else {
                local.memory_mb
            },
            threads: local.threads,
            limits: Limits {
                timeout,
                output_bytes: 65_536,
                address_space_bytes: pm_executor::UNLIMITED_ADDRESS_SPACE,
            },
            sandbox: sandbox.clone(),
        };
        match verifier.check_environment(&[name.as_str()], stop) {
            Ok(_) => {
                result.verified.insert(name.clone());
            }
            Err(
                pm_verifier_domain::ExecutionClass::ResourceLimit
                | pm_verifier_domain::ExecutionClass::Transport,
            ) => {
                result.retry.push(name.clone());
            }
            Err(_) => (),
        }
    }
    result
}

pub(super) fn measure_until_shutdown(
    local: &LocalLeanConfig,
    configured: &[String],
    workspace_lock: Option<&Path>,
    sandbox: &SandboxPolicy,
    shutdown: &super::ShutdownControl,
    heartbeat: &std::path::Path,
) -> Measurement {
    run_until_shutdown(shutdown, heartbeat, |stop| {
        measure_with_options(local, configured, workspace_lock, sandbox, stop)
    })
}

pub(super) fn seed_header_until_shutdown(
    local: &LocalLeanConfig,
    workspace_lock: Option<&Path>,
    sandbox: &SandboxPolicy,
    threads: u16,
    shutdown: &super::ShutdownControl,
    heartbeat: &std::path::Path,
) -> Result<std::sync::Arc<pm_executor::incremental_header::MathlibHeaderSnapshot>, ExecutionClass>
{
    let default_lock = local.directory.join(".workspace.lock");
    let lock = workspace_lock.unwrap_or(&default_lock);
    run_until_shutdown(shutdown, heartbeat, |stop| {
        let verifier = Verifier {
            lean: &local.lean,
            lake: local.lake.as_deref(),
            directory: &local.directory,
            workspace_lock: lock,
            baseline: TrustedBaseline {
                lean_toolchain: &local.toolchain,
                lake_manifest_sha256: &local.manifest_sha256,
                project_revision: &local.revision,
            },
            memory_mb: local.memory_mb.max(MATHLIB_LEAN_MEMORY_MB),
            threads,
            limits: Limits {
                timeout: Duration::from_secs(local.timeout_secs),
                output_bytes: 65_536,
                address_space_bytes: pm_executor::UNLIMITED_ADDRESS_SPACE,
            },
            sandbox: sandbox.clone(),
        };
        pm_executor::incremental_header::MathlibHeaderSnapshot::seed(&verifier, stop)
            .map(std::sync::Arc::new)
    })
}

fn run_until_shutdown<T: Send>(
    shutdown: &super::ShutdownControl,
    heartbeat: &Path,
    task: impl FnOnce(&AtomicBool) -> T + Send,
) -> T {
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let task = scope.spawn(|| task(&stop));
        let mut last_heartbeat = Instant::now();
        while !task.is_finished() {
            if last_heartbeat.elapsed() >= Duration::from_secs(15) {
                super::touch_heartbeat(heartbeat);
                last_heartbeat = Instant::now();
            }
            if shutdown.phase() != super::ShutdownPhase::Running {
                stop.store(true, std::sync::atomic::Ordering::Release);
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        task.join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn configured_names_are_exact_and_bounded() {
        assert_eq!(
            header(&parse(Some("Toy.Base, Lean")).unwrap()),
            "Lean,Toy.Base"
        );
        for bad in [
            "Lean,",
            "Lean,Lean",
            "Toy..Base",
            "Lean\nimport Evil",
            "A B",
            "../X",
        ] {
            assert!(parse(Some(bad)).is_err(), "{bad}");
        }
        assert!(parse(None).unwrap().is_empty());
        assert!(parse(Some(
            &((0..129)
                .map(|i| format!("M{i}"))
                .collect::<Vec<_>>()
                .join(","))
        ))
        .is_err());
    }
}
