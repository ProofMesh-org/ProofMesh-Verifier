//! Explicitly configured, data-only Lean executors for the trusted service.
//! No paths, allowlists or admission decisions come from a job.
use super::{
    plan::{failure_class_for_non_diag, is_safe_abs_path, LocalLeanConfig},
    ServiceError,
};
use pm_executor::{
    certificate,
    preflight::Toolkit,
    verification::{Module, Verdict, Verifier},
    ProbeOutcome, TrustedBaseline,
};
use pm_verifier_contract::{
    lean::{valid_module_name, LeanLane},
    protocol::{FailureClass, Outcome, Request},
};
use pm_verifier_domain::ExecutionClass;
use std::{
    collections::BTreeSet,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::Instant,
};

type ResultTuple = (Outcome, Option<FailureClass>, Option<String>);
const UNAVAILABLE: ResultTuple = (Outcome::InfraFault, Some(FailureClass::Environment), None);
const PASSED: ResultTuple = (Outcome::Passed, None, None);

pub(super) struct Specialized {
    pub(super) lane: LeanLane,
    toolkit: Option<(PathBuf, PathBuf)>,
    modules: BTreeSet<String>,
}

fn executable(path: &Path) -> bool {
    is_safe_abs_path(path)
        && path
            .metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

fn failure(class: ExecutionClass) -> ResultTuple {
    match class {
        ExecutionClass::LeanDiag => (Outcome::Failed, Some(FailureClass::ProofRejected), None),
        ExecutionClass::ResourceLimit => {
            (Outcome::InfraFault, Some(FailureClass::ResourceLimit), None)
        }
        ExecutionClass::EnvFault | ExecutionClass::Transport => UNAVAILABLE,
    }
}

fn verdict(result: Verdict) -> ResultTuple {
    if result.ok && result.guard_ok && result.compiler_checked {
        PASSED
    } else {
        failure(result.execution_class.unwrap_or(ExecutionClass::EnvFault))
    }
}

impl Specialized {
    pub(super) fn load(
        cap: Option<&str>,
        environment: Option<&str>,
        local: Option<&LocalLeanConfig>,
        mut get: impl FnMut(&'static str) -> Result<Option<String>, ServiceError>,
    ) -> Result<Option<Self>, ServiceError> {
        let Some(cap) = cap.filter(|cap| cap.starts_with("lean4:")) else {
            return Ok(None);
        };
        let lane = LeanLane::from_scope(cap, environment.unwrap_or_default()).ok_or(
            ServiceError::Config("unsupported Lean capability or missing build tier"),
        )?;
        if lane.is_l1_family() {
            return Ok(None);
        }
        let Some(local) = local.filter(|l| environment.is_some() && executable(&l.lean)) else {
            return Err(ServiceError::Config(
                "specialized lane requires an explicit environment and local Lean baseline",
            ));
        };
        TrustedBaseline {
            lean_toolchain: &local.toolchain,
            lake_manifest_sha256: &local.manifest_sha256,
            project_revision: &local.revision,
        }
        .validate_deployed(&local.directory)
        .map_err(ServiceError::Config)?;
        if lane != LeanLane::Axioms && !local.lake.as_deref().is_some_and(executable) {
            return Err(ServiceError::Config(
                "specialized lane requires a local Lake executable",
            ));
        }
        if lane == LeanLane::Closure && super::plan::closure_cache_path().is_none() {
            return Err(ServiceError::Config(
                "closure lane requires a private PM_CLOSURE_CACHE directory",
            ));
        }
        let mut config = Self {
            lane,
            toolkit: None,
            modules: BTreeSet::new(),
        };
        match lane {
            LeanLane::L2 => {
                let bin = get("PM_VERIFY_TOOLKIT_BIN")?
                    .map(PathBuf::from)
                    .filter(|p| executable(p))
                    .ok_or(ServiceError::Config("L2 requires PM_VERIFY_TOOLKIT_BIN"))?;
                let repo = get("PM_VERIFY_TOOLKIT_REPO")?
                    .map(PathBuf::from)
                    .filter(|p| is_safe_abs_path(p) && p.is_dir())
                    .ok_or(ServiceError::Config("L2 requires PM_VERIFY_TOOLKIT_REPO"))?;
                config.toolkit = Some((bin, repo));
            }
            LeanLane::Certificate => {
                let checker = local.directory.join(".lake/build/bin/checklemma");
                if !executable(&checker) || checker.canonicalize().as_ref().ok() != Some(&checker) {
                    return Err(ServiceError::Config(
                        "certificate requires an admitted local checklemma",
                    ));
                }
            }
            LeanLane::Closure => {}
            LeanLane::BuildL1 | LeanLane::BuildL2 => {
                let list = get("PM_VERIFY_BUILD_MODULES")?
                    .ok_or(ServiceError::Config("missing PM_VERIFY_BUILD_MODULES"))?;
                for name in list.split(',').map(str::trim) {
                    if !valid_module_name(name)
                        || config.modules.len() >= 256
                        || !config.modules.insert(name.to_owned())
                    {
                        return Err(ServiceError::Config("invalid PM_VERIFY_BUILD_MODULES"));
                    }
                }
            }
            _ => {}
        }
        Ok(Some(config))
    }

    pub(super) fn execute(
        &self,
        mut verifier: Verifier<'_>,
        module: &Module<'_>,
        request: &Request,
        stop: &AtomicBool,
    ) -> ResultTuple {
        let Some(target) = module.target_module else {
            return UNAVAILABLE;
        };
        if verifier
            .baseline
            .validate_deployed(verifier.directory)
            .is_err()
        {
            return UNAVAILABLE;
        }
        match self.lane {
            LeanLane::Axioms => {
                // Audit the exact frozen type as well as the named local declaration.
                let start = Instant::now();
                let checked = verdict(verifier.verify(module, stop));
                if checked != PASSED {
                    return checked;
                }
                verifier.limits.timeout = verifier.limits.timeout.saturating_sub(start.elapsed());
                if verifier.limits.timeout.is_zero() {
                    return (Outcome::InfraFault, Some(FailureClass::Timeout), None);
                }
                verdict(verifier.check_axioms(module.source, target, module.allowed_imports, stop))
            }
            LeanLane::L2 => {
                let Some((executable, repository)) = &self.toolkit else {
                    return UNAVAILABLE;
                };
                verdict(verifier.preflight(
                    module,
                    Toolkit {
                        executable,
                        repository,
                    },
                    stop,
                ))
            }
            LeanLane::BuildL1 | LeanLane::BuildL2 => {
                if !self.modules.contains(target) || !module.allowed_imports.is_empty() {
                    return UNAVAILABLE;
                }
                match verifier.build_bound_module(target, module.source.as_bytes(), stop) {
                    ProbeOutcome::Checked => PASSED,
                    ProbeOutcome::Failed {
                        class: class @ ExecutionClass::ResourceLimit,
                        diagnostic,
                    } => (
                        Outcome::InfraFault,
                        Some(failure_class_for_non_diag(Some(class), &diagnostic)),
                        None,
                    ),
                    ProbeOutcome::Failed { class, .. } => failure(class),
                }
            }
            LeanLane::Certificate => {
                let [signature] = module.signatures else {
                    return UNAVAILABLE;
                };
                let Some(statement) = signature.strip_prefix(&format!("theorem {target} : "))
                else {
                    return UNAVAILABLE;
                };
                match certificate::export(
                    &verifier,
                    module,
                    statement,
                    &request.content_sha256,
                    stop,
                ) {
                    // Export checks the statement, dependencies and bytes again. Only
                    // the digest crosses the boundary, never a proof or a local path.
                    Ok(artifact) => (
                        Outcome::Passed,
                        None,
                        Some(format!("sha256:{}", artifact.sha256)),
                    ),
                    Err(class) => failure(class),
                }
            }
            LeanLane::Closure => UNAVAILABLE,
            LeanLane::L1 | LeanLane::L1Glue | LeanLane::L1Draft => UNAVAILABLE,
        }
    }
}
