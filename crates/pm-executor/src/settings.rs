//! Operator configuration only. These defaults never grant Worker admission.
use std::path::{Path, PathBuf};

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
        let mut cores = host_cores;
        if let Some(raw) = cpu_max {
            let mut parts = raw.split_whitespace();
            let quota = parts.next()?;
            let period = parts.next()?.parse::<u64>().ok()?;
            if period == 0 || parts.next().is_some() {
                return None;
            }
            if quota != "max" {
                let q = quota.parse::<u64>().ok()?;
                if q == 0 {
                    return None;
                }
                cores = u64::from(cores).min(q.div_ceil(period)) as u16;
            }
        }
        Some((
            ((u64::from(mib) * 85) / 100).max(1) as u32,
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
        assert_eq!(node.slot("8g", 24, None), Some((6963, 24)));
        assert_eq!(node.build, Some(false));
        assert!(!node.admission);
        let ops = Options::default().with_preset("ops").unwrap();
        assert_eq!(ops.build, Some(true));
        assert_eq!(ops.reserve_short_slot, Some(true));
        assert!(!ops.admission);
        assert_eq!(ops.slot("12G", 24, Some("550000 100000")), Some((10444, 3)));
        let explicit = Options {
            max_concurrency: Some(3),
            build: Some(false),
            reserve_short_slot: Some(false),
            admission: true,
        };
        assert_eq!(explicit.with_preset("ops"), Some(explicit));
        assert_eq!(explicit.slot("512m", 2, None), Some((435, 1)));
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
