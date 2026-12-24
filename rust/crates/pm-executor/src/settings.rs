//! Operator configuration only. These defaults never grant Worker admission.
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadConfigError {
    Invalid,
    OverBudget,
}

/// CPU budget is the intersection of affinity and every visible ancestor quota.
/// Each quota is a raw cgroup `cpu.max` value (or v1 quota/period pair).
pub fn effective_cpu_millis(
    affinity_cores: u16,
    quotas: impl IntoIterator<Item = String>,
) -> Option<u64> {
    if affinity_cores == 0 {
        return None;
    }
    let mut budget = u64::from(affinity_cores) * 1000;
    for raw in quotas {
        let parts: Vec<_> = raw.split_whitespace().collect();
        if parts.len() != 2 {
            return None;
        }
        if parts[0] == "max" {
            continue;
        }
        let quota = parts[0].parse::<u64>().ok()?;
        let period = parts[1].parse::<u64>().ok()?;
        if quota == 0 || period == 0 {
            return None;
        }
        budget = budget.min(quota.saturating_mul(1000) / period);
    }
    (budget > 0).then_some(budget)
}

/// Resolve the integer Lean thread count against the same CPU share used by
/// admission. Fractional CPU shares still permit one thread (cgroup throttles it).
pub fn resolve_lean_threads(
    explicit: Option<u16>,
    affinity_cores: u16,
    effective_cpu_millis: u64,
) -> Result<u16, ThreadConfigError> {
    let requested =
        explicit.unwrap_or_else(|| effective_cpu_millis.div_ceil(1000).clamp(1, 16) as u16);
    if !(1..=64).contains(&requested) || affinity_cores == 0 || effective_cpu_millis == 0 {
        return Err(ThreadConfigError::Invalid);
    }
    let allocatable = effective_cpu_millis
        .div_ceil(1000)
        .min(u64::from(affinity_cores))
        .max(1) as u16;
    if explicit.is_some() && requested > allocatable {
        return Err(ThreadConfigError::OverBudget);
    }
    Ok(requested)
}

/// Conservative import detection shared by local, remote, and Personal paths.
pub fn needs_mathlib(source: &str, imports: &[String], metadata_known: bool) -> bool {
    if !metadata_known {
        return true;
    }
    let Some(visible) = crate::guard::mask_comments(source) else {
        // An invalid source must never be admitted with an understated heap.
        return true;
    };
    pm_verifier_contract::protocol::needs_mathlib(imports)
        || visible.lines().any(|line| {
            let line = line.trim_start();
            line.strip_prefix("import")
                .and_then(|rest| rest.strip_prefix([' ', '\t']))
                .is_some_and(|rest| {
                    rest.split_whitespace()
                        .any(|name| name == "Mathlib" || name.starts_with("Mathlib."))
                })
        })
        || pm_verifier_contract::protocol::closure_needs_mathlib(source)
}

pub const DEFAULT_TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub max_concurrency: Option<u16>,
    pub reserve_short_slot: Option<bool>,
    pub build: Option<bool>,
    pub admission: bool,
}
impl Options {
    /// Preserve explicitly stated flags, including negative ones.
    pub fn with_preset(mut self, preset: &str) -> Option<Self> {
        match preset {
            "node" => {
                self.max_concurrency.get_or_insert(1);
                self.reserve_short_slot.get_or_insert(false);
                self.build.get_or_insert(false);
            }
            "ops" => {
                self.reserve_short_slot.get_or_insert(true);
                self.build.get_or_insert(true);
            }
            _ => return None,
        }
        (self.max_concurrency != Some(0)).then_some(self)
    }
    /// Compute Lean's -M and -j from a measured CPU grant and a per-slot hard
    /// memory limit. The deployment separately enforces its cgroup ceilings.
    pub fn slot(self, memory: &str, host_cores: u16, cpu_max: Option<&str>) -> Option<(u32, u16)> {
        let slots = self.max_concurrency.unwrap_or(2);
        if slots == 0 || host_cores == 0 || !memory.is_ascii() || memory.len() < 2 {
            return None;
        }
        let (digits, unit) = memory.split_at(memory.len() - 1);
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mib = digits.parse::<u32>().ok()?.checked_mul(match unit {
            "g" | "G" => 1024,
            "m" | "M" => 1,
            _ => return None,
        })?;
        if mib == 0 {
            return None;
        }
        let quotas = cpu_max.map(str::to_owned).into_iter();
        let cores = effective_cpu_millis(host_cores, quotas)?
            .div_ceil(1000)
            .min(u64::from(u16::MAX)) as u16;
        Some((
            crate::resources::slot_heap_mib(mib)?,
            (cores / slots).max(1),
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Config,
    Environment,
    Default,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Toolchain {
    pub pin: String,
    pub source: Source,
    /// Invalid values are never echoed to logs.
    pub ignored: Option<Source>,
}
impl Toolchain {
    pub fn resolve(config: Option<&str>, environment: Option<&str>) -> Self {
        let mut ignored = None;
        for (source, raw) in [(Source::Config, config), (Source::Environment, environment)] {
            let Some(value) = raw.filter(|s| !s.is_empty()) else {
                continue;
            };
            let version = value
                .trim()
                .strip_prefix("leanprover/lean4:")
                .unwrap_or(value.trim());
            let pin = format!(
                "leanprover/lean4:v{}",
                version.strip_prefix('v').unwrap_or(version)
            );
            if crate::baseline::version(&pin).is_some() {
                return Self {
                    pin,
                    source,
                    ignored,
                };
            }
            ignored = Some(source);
        }
        Self {
            pin: DEFAULT_TOOLCHAIN.into(),
            source: Source::Default,
            ignored,
        }
    }
    pub fn bin(&self, home: &Path) -> Option<PathBuf> {
        let version = crate::baseline::version(&self.pin)?;
        home.is_absolute().then(|| {
            home.join(".elan/toolchains")
                .join(format!("leanprover--lean4---v{version}"))
                .join("bin")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn threads_follow_effective_slots_and_cpu_quota() {
        for (slots, threads) in [(1, 11), (4, 2), (16, 1)] {
            let options = Options {
                max_concurrency: Some(slots),
                ..Default::default()
            };
            assert_eq!(
                options.slot("8g", 24, Some("1100000 100000")).unwrap().1,
                threads
            );
            assert_eq!(options.slot("8g", 11, None).unwrap().1, threads);
        }
    }

    #[test]
    fn presets_never_override_explicit_flags_or_imply_admission() {
        let node = Options::default().with_preset("node").unwrap();
        assert_eq!(node.slot("8g", 24, None), Some((5051, 24)));
        assert_eq!(node.build, Some(false));
        assert!(!node.admission);
        let ops = Options::default().with_preset("ops").unwrap();
        assert_eq!(ops.build, Some(true));
        assert_eq!(ops.reserve_short_slot, Some(true));
        assert!(!ops.admission);
        assert_eq!(ops.slot("12G", 24, Some("550000 100000")), Some((8145, 3)));
        let explicit = Options {
            max_concurrency: Some(3),
            build: Some(false),
            reserve_short_slot: Some(false),
            admission: true,
        };
        assert_eq!(explicit.with_preset("ops"), Some(explicit));
        assert_eq!(explicit.slot("512m", 2, None), None);
        for value in ["0g", "-1g", "8gb", "4294967295G", "λ"] {
            assert_eq!(node.slot(value, 4, None), None);
        }
        assert!(ops.slot("1g", 4, Some("8 0")).is_none());
        assert!(ops.with_preset("cluster").is_none());
    }
    #[test]
    fn worker_presets_fill_only_unset_options() {
        let node = Options {
            max_concurrency: Some(1),
            reserve_short_slot: Some(false),
            build: Some(false),
            admission: false,
        };
        let ops = Options {
            max_concurrency: None,
            reserve_short_slot: Some(true),
            build: Some(true),
            admission: false,
        };
        for (name, defaults) in [("node", node), ("ops", ops)] {
            assert_eq!(Options::default().with_preset(name), Some(defaults));
            for build in [None, Some(false), Some(true)] {
                for reserve_short_slot in [None, Some(false), Some(true)] {
                    for max_concurrency in [None, Some(3)] {
                        let stated = Options {
                            build,
                            reserve_short_slot,
                            max_concurrency,
                            admission: true,
                        };
                        let expected = Options {
                            build: build.or(defaults.build),
                            reserve_short_slot: reserve_short_slot.or(defaults.reserve_short_slot),
                            max_concurrency: max_concurrency.or(defaults.max_concurrency),
                            admission: true,
                        };
                        assert_eq!(
                            stated.with_preset(name),
                            Some(expected),
                            "{name} {stated:?}"
                        );
                    }
                }
            }
        }
        assert_eq!(Options::default().with_preset("cluster"), None);
    }

    #[test]
    fn cpu_intersection_keeps_fractional_capacity_but_rejects_explicit_overrun() {
        assert_eq!(
            effective_cpu_millis(24, ["400000 100000".into()]),
            Some(4000)
        );
        assert_eq!(
            effective_cpu_millis(24, ["400000 100000".into(), "max 100000".into()]),
            Some(4000)
        );
        assert_eq!(resolve_lean_threads(None, 24, 500), Ok(1));
        assert_eq!(resolve_lean_threads(Some(1), 24, 500), Ok(1));
        assert_eq!(
            resolve_lean_threads(Some(2), 24, 500),
            Err(ThreadConfigError::OverBudget)
        );
        assert_eq!(
            resolve_lean_threads(Some(65), 24, 64000),
            Err(ThreadConfigError::Invalid)
        );
    }

    #[test]
    fn mathlib_demand_is_conservative_and_uses_contract_rule() {
        assert!(needs_mathlib("theorem x : True := by trivial", &[], false));
        assert!(needs_mathlib(
            "import Mathlib.Data.Nat.Basic\nexample : True := by trivial",
            &[],
            true
        ));
        assert!(needs_mathlib("", &["Mathlib.Algebra".to_string()], true));
        assert!(!needs_mathlib("import Lean\n", &["Lean".to_string()], true));
        assert!(!needs_mathlib(
            "/-\nimport Mathlib\n/- nested\nimport Mathlib.Data.Nat\n-/\n-/\nimport Lean\n",
            &[],
            true
        ));
        assert!(needs_mathlib("/- note -/ import\tMathlib", &[], true));
        assert!(needs_mathlib("/- unfinished import Mathlib", &[], true));
    }

    #[test]
    fn canonical_toolchain_and_override_precedence() {
        let t = Toolchain::resolve(Some("other/lean:v4.36.0"), Some("4.38.0-rc1"));
        assert_eq!(t.source, Source::Environment);
        assert_eq!(t.ignored, Some(Source::Config));
        let home = std::env::current_dir().unwrap().join("test-home");
        assert_eq!(
            t.bin(&home).unwrap(),
            home.join(".elan/toolchains/leanprover--lean4---v4.38.0-rc1/bin")
        );
        assert!(t.bin(Path::new("relative-home")).is_none());
        for s in [
            "4.36.0",
            "v4.36.0",
            "leanprover/lean4:4.36.0",
            DEFAULT_TOOLCHAIN,
        ] {
            let t = Toolchain::resolve(Some(s), Some("4.37.0"));
            assert_eq!(t.source, Source::Config);
            assert_eq!(t.pin, DEFAULT_TOOLCHAIN);
        }
        assert_eq!(Toolchain::resolve(None, None).source, Source::Default);
    }
}
