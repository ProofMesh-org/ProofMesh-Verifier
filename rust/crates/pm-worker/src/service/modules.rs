//! Operator-selected modules measured in the pinned local Lean environment.
use super::{
    plan::{LocalLeanConfig, MATHLIB_LEAN_MEMORY_MB},
    ServiceError,
};
use pm_executor::{verification::Verifier, Limits, TrustedBaseline};
use pm_verifier_contract::lean::valid_module_name;
use std::{
    collections::BTreeSet,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

const MAX_MODULES: usize = 128;
const MAX_HEADER_BYTES: usize = 8192;
const TOTAL_PROBE_TIME: Duration = Duration::from_secs(120);
const PROBE_TIME: Duration = Duration::from_secs(30);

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

pub(super) fn measure(local: &LocalLeanConfig, configured: &BTreeSet<String>) -> BTreeSet<String> {
    let baseline = TrustedBaseline {
        lean_toolchain: &local.toolchain,
        lake_manifest_sha256: &local.manifest_sha256,
        project_revision: &local.revision,
    };
    if baseline.validate_deployed(&local.directory).is_err() {
        return BTreeSet::new();
    }
    let start = Instant::now();
    let stop = AtomicBool::new(false);
    let lock = local.directory.join(".workspace.lock");
    let mut verified = BTreeSet::new();
    for name in configured {
        let timeout = PROBE_TIME.min(TOTAL_PROBE_TIME.saturating_sub(start.elapsed()));
        if timeout.is_zero() {
            break;
        }
        let verifier = Verifier {
            lean: &local.lean,
            lake: local.lake.as_deref(),
            directory: &local.directory,
            workspace_lock: &lock,
            baseline,
            memory_mb: if name == "Mathlib" || name.starts_with("Mathlib.") {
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
        };
        if verifier.check_environment(&[name.as_str()], &stop).is_ok() {
            verified.insert(name.clone());
        }
    }
    verified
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
