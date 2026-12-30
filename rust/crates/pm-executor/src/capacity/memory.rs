use super::{MemoryPressure, MemorySample, GIB};
use std::{
    fs,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

fn counter(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}
fn field(data: &str, key: &str) -> Option<u64> {
    data.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        if parts.next()?.trim_end_matches(':') == key {
            parts.next()?.parse().ok()
        } else {
            None
        }
    })
}
fn min_with(value: &mut Option<u64>, limit: u64) {
    *value = Some(value.map_or(limit, |n| n.min(limit)));
}

/// Procfs may report a host path outside a subtree mount. Start at the
/// nearest visible ancestor and never use parent components to leave the mount.
pub(crate) fn visible_group(base: &Path, name: &str) -> PathBuf {
    let relative = Path::new(name.trim_start_matches('/'));
    if !relative
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return base.to_owned();
    }
    let mut group = base.join(relative);
    // Only a missing path permits fallback. Permission and I/O errors must
    // reach the sampler instead of silently dropping a tighter child quota.
    while group != base && matches!(group.try_exists(), Ok(false)) {
        if !group.pop() {
            return base.to_owned();
        }
    }
    group
}

pub fn sample_memory(proc: &Path, cgroups: &Path) -> MemorySample {
    let info = fs::read_to_string(proc.join("meminfo")).unwrap_or_default();
    let kib = |name| field(&info, name).and_then(|n| n.checked_mul(1024));
    let mut sample = MemorySample {
        available_bytes: kib("MemAvailable"),
        total_bytes: kib("MemTotal"),
        ..Default::default()
    };
    let Ok(groups) = fs::read_to_string(proc.join("self/cgroup")) else {
        sample.cgroup_read_error = true;
        return sample;
    };
    let mut membership = None;
    for row in groups.lines() {
        let Some((controllers, name)) = row
            .split_once(':')
            .and_then(|(_, rest)| rest.split_once(':'))
        else {
            continue;
        };
        if controllers.split(',').any(|s| s == "memory") {
            membership = Some((true, name));
            break;
        }
        if controllers.is_empty() {
            membership = Some((false, name));
        }
    }
    let Some((v1, name)) = membership else {
        return sample;
    };
    let (base, limit, usage, events) = if v1 {
        (
            cgroups.join("memory"),
            "memory.limit_in_bytes",
            "memory.usage_in_bytes",
            "memory.oom_control",
        )
    } else {
        (
            cgroups.to_path_buf(),
            "memory.max",
            "memory.current",
            "memory.events",
        )
    };
    let mut group = visible_group(&base, name);
    let mut found_limit = false;
    let mut read_error = false;
    sample.cgroup_oom_kill = field(
        &fs::read_to_string(group.join(events)).unwrap_or_default(),
        "oom_kill",
    );
    loop {
        if group == base && !group.join(limit).exists() {
            break;
        }
        let raw_limit = fs::read_to_string(group.join(limit));
        if let Ok(raw) = &raw_limit {
            if raw.trim() == "max" || raw.trim().parse::<u64>().is_ok_and(|n| n >= 1 << 60) {
                // Explicitly unlimited at this ancestor.
            } else if let Some(max) = raw.trim().parse::<u64>().ok().filter(|n| *n > 0) {
                found_limit = true;
                sample.total_bytes = sample.total_bytes.map(|total| total.min(max));
                match counter(&group.join(usage)) {
                    Some(used) => {
                        let reclaimable = if v1 {
                            0
                        } else {
                            field(
                                &fs::read_to_string(group.join("memory.stat")).unwrap_or_default(),
                                "inactive_file",
                            )
                            .unwrap_or(0)
                        };
                        let free = max.saturating_sub(used.saturating_sub(reclaimable));
                        min_with(&mut sample.cgroup_remaining_bytes, free);
                        sample.available_bytes = sample.available_bytes.map(|n| n.min(free));
                    }
                    None => read_error = true,
                }
            } else {
                read_error = true;
            }
        } else {
            read_error = true;
        }
        if found_limit && sample.cgroup_remaining_bytes.is_none() {
            read_error = true;
        }
        if group == base || !group.pop() {
            break;
        }
    }
    sample.cgroup_limited = Some(found_limit);
    sample.cgroup_read_error = read_error;
    sample
}

impl MemoryPressure {
    pub fn paused(&self) -> bool {
        self.paused
    }
    /// A failed sample or pending pressure recovery cannot admit new work.
    pub fn available_bytes(&self) -> u64 {
        if self.paused {
            0
        } else {
            self.sample.available_bytes.unwrap_or(0)
        }
    }
    pub fn recovery_samples(&self) -> u8 {
        self.recovered
    }
    /// Inject a monotonic timestamp and a sampler to share the same state across slots.
    pub fn update(&mut self, now: Instant, read: impl FnOnce() -> MemorySample) -> MemorySample {
        let spaced = self
            .last
            .is_none_or(|last| now.saturating_duration_since(last) >= Duration::from_secs(1));
        self.sample = read();
        let available = self.sample.available_bytes;
        if available.is_none()
            || self.sample.cgroup_read_error
            || available.is_some_and(|n| n < 3 * GIB || (self.paused && n < 7 * GIB / 2))
        {
            self.paused = true;
            self.recovered = 0;
            self.last = Some(now);
        }
        if self.paused && spaced {
            self.last = Some(now);
            self.recovered =
                if available.is_some_and(|n| n >= 7 * GIB / 2) && !self.sample.cgroup_read_error {
                    self.recovered.saturating_add(1)
                } else {
                    0
                };
            if self.recovered >= 3 {
                self.paused = false;
                self.recovered = 0;
            }
        }
        self.sample
    }
}
