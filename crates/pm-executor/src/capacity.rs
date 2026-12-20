//! Host and cgroup memory estimates for local scheduling. A shared cgroup's
//! OOM count is evidence about the whole group, never about an individual job.
use std::{
    fs,
    path::{Component, Path},
    time::{Duration, Instant},
};
const GIB: u64 = 1 << 30;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MemorySample {
    pub available_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub cgroup_remaining_bytes: Option<u64>,
    pub cgroup_oom_kill: Option<u64>,
}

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

pub fn sample_memory(proc: &Path, cgroups: &Path) -> MemorySample {
    let info = fs::read_to_string(proc.join("meminfo")).unwrap_or_default();
    let kib = |name| field(&info, name).and_then(|n| n.checked_mul(1024));
    let mut sample = MemorySample {
        available_bytes: kib("MemAvailable"),
        total_bytes: kib("MemTotal"),
        ..Default::default()
    };
    let groups = fs::read_to_string(proc.join("self/cgroup")).unwrap_or_default();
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
    let relative = Path::new(name.trim_start_matches('/'));
    let mut group = if relative
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
    {
        base.join(relative)
    } else {
        base.clone()
    };
    while group != base && !group.is_dir() {
        if !group.pop() {
            return sample;
        }
    }
    sample.cgroup_oom_kill = field(
        &fs::read_to_string(group.join(events)).unwrap_or_default(),
        "oom_kill",
    );
    loop {
        if let Some(max) = counter(&group.join(limit)).filter(|n| *n < 1 << 60) {
            min_with(&mut sample.total_bytes, max);
            if let Some(used) = counter(&group.join(usage)) {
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
                min_with(&mut sample.available_bytes, free);
            }
        }
        if group == base || !group.pop() {
            break;
        }
    }
    sample
}

#[derive(Debug, Default)]
pub struct MemoryPressure {
    last: Option<Instant>,
    sample: MemorySample,
    paused: bool,
    recovered: u8,
}
impl MemoryPressure {
    pub fn paused(&self) -> bool {
        self.paused
    }
    pub fn recovery_samples(&self) -> u8 {
        self.recovered
    }
    /// Inject a monotonic timestamp and a sampler to share the same state across slots.
    pub fn update(&mut self, now: Instant, read: impl FnOnce() -> MemorySample) -> MemorySample {
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(1))
        {
            return self.sample;
        }
        self.last = Some(now);
        self.sample = read();
        let available = self.sample.available_bytes;
        if available.is_some_and(|n| n < 3 * GIB) {
            self.paused = true;
        }
        if self.paused {
            self.recovered = if available.is_some_and(|n| n >= 7 * GIB / 2) {
                self.recovered + 1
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
