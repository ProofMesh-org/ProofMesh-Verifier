//! Linux process affinity and visible cgroup ceilings. Never derive an
//! address-space limit from these physical memory estimates.
use crate::capacity::{sample_memory, MemorySample, ResourceBudget, ResourceNeed};
use crate::settings::effective_cpu_millis;
use std::{env, fs, io, path::Path};

pub const DEFAULT_MAX_CONCURRENCY: u16 = 4;
pub const MAX_CONCURRENCY_LIMIT: u16 = 64;
const MATHLIB_MEMORY_MB: u32 = 8_192;

/// Parse the operator concurrency limit once per budget sample. Invalid values
/// are rejected by the Worker configuration loader and conservatively collapse
/// direct callers to one slot through `sample_budget`.
pub fn max_concurrency_limit() -> Result<u16, &'static str> {
    let Some(raw) = env::var_os("PM_VERIFY_MAX_CONCURRENCY") else {
        return Ok(DEFAULT_MAX_CONCURRENCY);
    };
    let raw = raw
        .into_string()
        .map_err(|_| "PM_VERIFY_MAX_CONCURRENCY must be valid UTF-8")?;
    let value = raw
        .parse::<u16>()
        .map_err(|_| "invalid PM_VERIFY_MAX_CONCURRENCY")?;
    if !(1..=MAX_CONCURRENCY_LIMIT).contains(&value) {
        return Err("PM_VERIFY_MAX_CONCURRENCY out of allowed range [1, 64]");
    }
    Ok(value)
}

/// Calculate conservative slots from the Mathlib cold-start estimate. The
/// 15% host headroom is shared with `slot_heap_mib`, so a 16 GiB node running
/// an 8 GiB Mathlib job remains a one-slot worker.
pub fn calculate_slots(
    total_memory_bytes: Option<u64>,
    cpu_millis: u64,
    lean_threads: u16,
    max_concurrency: u16,
) -> u16 {
    let lean = lean_need(lean_threads.max(1), MATHLIB_MEMORY_MB, cpu_millis.max(1));
    let memory_slots = total_memory_bytes
        .map(|total| total.saturating_mul(85) / 100 / lean.memory_bytes)
        .unwrap_or(1);
    let cpu_slots = cpu_millis / lean.cpu_millis.max(1);
    memory_slots
        .min(cpu_slots)
        .clamp(1, u64::from(max_concurrency)) as u16
}

pub fn sample_budget(proc: &Path, cgroups: &Path) -> (ResourceBudget, MemorySample) {
    sample_budget_with_threads(proc, cgroups, 1)
}

pub fn sample_budget_with_threads(
    proc: &Path,
    cgroups: &Path,
    lean_threads: u16,
) -> (ResourceBudget, MemorySample) {
    sample_budget_with_limit(
        proc,
        cgroups,
        lean_threads,
        max_concurrency_limit().unwrap_or(1),
    )
}

/// Sample dynamic resources against the operator limit captured at startup.
pub fn sample_budget_with_limit(
    proc: &Path,
    cgroups: &Path,
    lean_threads: u16,
    max_concurrency: u16,
) -> (ResourceBudget, MemorySample) {
    let memory = sample_memory(proc, cgroups);
    let cpu_millis = cpu_budget(proc, cgroups).unwrap_or(0);
    let budget = ResourceBudget {
        cpu_millis,
        memory_bytes: memory.total_bytes.unwrap_or(0),
        slots: calculate_slots(
            memory.available_bytes.or(memory.total_bytes),
            cpu_millis,
            lean_threads,
            max_concurrency,
        ),
    };
    (budget, memory)
}

/// Keep the original 15% slot headroom for the host and resident processes,
/// then account for the same mapped pages and fixed costs as lean_need.
pub(crate) fn slot_heap_mib(slot: u32) -> Option<u32> {
    let usable = u64::from(slot) * 85 / 100;
    let heap =
        usable.checked_sub((crate::capacity::DEFAULT_SAFETY_MARGIN_BYTES >> 20) + 256)? * 8 / 9;
    (heap > 0).then_some(heap as u32)
}

/// Allow 256 MiB for process overhead plus 1/8 of the Lean heap budget
/// for resident mappings. This is a scheduling estimate, not an RSS cap.
pub fn lean_need(threads: u16, memory_mb: u32, cpu_millis: u64) -> ResourceNeed {
    let heap = u64::from(memory_mb) << 20;
    ResourceNeed {
        cpu_millis: (u64::from(threads) * 1000).min(cpu_millis),
        memory_bytes: heap + heap / 8 + (256 << 20),
    }
}

fn affinity(status: &str) -> Option<u16> {
    let list = status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))?;
    list.trim().split(',').try_fold(0u16, |count, range| {
        let (first, last) = range.split_once('-').unwrap_or((range, range));
        let width = last
            .parse::<u16>()
            .ok()?
            .checked_sub(first.parse().ok()?)?
            .checked_add(1)?;
        count.checked_add(width)
    })
}

fn cpu_budget(proc: &Path, cgroups: &Path) -> Option<u64> {
    let cores = affinity(&fs::read_to_string(proc.join("self/status")).ok()?)?;
    let membership = fs::read_to_string(proc.join("self/cgroup")).ok()?;
    let mut unified = None;
    let mut legacy = None;
    for line in membership.lines() {
        let mut fields = line.splitn(3, ':');
        fields.next()?;
        let controllers = fields.next()?;
        let path = fields.next()?;
        if controllers.is_empty() {
            unified = Some(path);
        }
        if controllers.split(',').any(|c| c == "cpu") {
            legacy = Some(path);
        }
    }
    let Some(name) = legacy.or(unified) else {
        return (!membership.is_empty()).then_some(u64::from(cores) * 1000);
    };
    let base = if legacy.is_some() {
        ["cpu", "cpu,cpuacct", "cpuacct,cpu"]
            .iter()
            .map(|n| cgroups.join(n))
            .find(|p| p.is_dir())?
    } else {
        cgroups.to_owned()
    };
    let mut dir = crate::capacity::visible_group(&base, name);
    let mut quotas = Vec::new();
    loop {
        if !dir.is_dir() {
            return None;
        }
        if legacy.is_some() {
            let quota = fs::read_to_string(dir.join("cpu.cfs_quota_us")).ok()?;
            let period = fs::read_to_string(dir.join("cpu.cfs_period_us")).ok()?;
            if quota.trim() != "-1" {
                quotas.push(format!("{} {}", quota.trim(), period.trim()));
            }
        } else {
            match fs::read_to_string(dir.join("cpu.max")) {
                Ok(raw) => quotas.push(raw),
                // Root or a subtree with no delegated CPU controller.
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(_) => return None,
            }
        }
        if dir == base || !dir.pop() {
            break;
        }
    }
    effective_cpu_millis(cores, quotas)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[test]
    fn intersect_ancestors_and_affinity_before_rounding() {
        let root = tempfile::tempdir().unwrap();
        let proc = root.path().join("proc");
        let groups = root.path().join("groups");
        fs::create_dir_all(proc.join("self")).unwrap();
        fs::create_dir_all(groups.join("parent/worker")).unwrap();
        fs::write(proc.join("self/status"), "Cpus_allowed_list:\t0-15,20-27\n").unwrap();
        fs::write(proc.join("self/cgroup"), "0::/parent/worker\n").unwrap();
        fs::write(groups.join("parent/worker/cpu.max"), "max 100000").unwrap();
        let quota = groups.join("parent/cpu.max");
        for (raw, expected) in [
            ("max 100000", 24000),
            ("400000 100000", 4000),
            ("50000 100000", 500),
            ("bad", 0),
        ] {
            fs::write(&quota, raw).unwrap();
            assert_eq!(sample_budget(&proc, &groups).0.cpu_millis, expected);
        }
        assert_eq!(lean_need(1, 1024, 500).cpu_millis, 500);
        assert!(lean_need(1, 8192, 4000).memory_bytes > 8 << 30);
    }

    #[test]
    fn cpu_membership_outside_visible_mount_uses_visible_root_quota() {
        let root = tempfile::tempdir().unwrap();
        let proc = root.path().join("proc");
        let groups = root.path().join("groups");
        fs::create_dir_all(proc.join("self")).unwrap();
        fs::create_dir_all(&groups).unwrap();
        fs::write(proc.join("self/status"), "Cpus_allowed_list:\t0-7\n").unwrap();
        fs::write(root.path().join("cpu.max"), "10000 100000").unwrap();
        fs::write(groups.join("cpu.max"), "150000 100000").unwrap();
        for path in ["/host/container/worker", "/.."] {
            fs::write(proc.join("self/cgroup"), format!("0::{path}\n")).unwrap();
            assert_eq!(sample_budget(&proc, &groups).0.cpu_millis, 1500);
        }
        fs::create_dir(groups.join("cpu")).unwrap();
        fs::write(groups.join("cpu/cpu.cfs_quota_us"), "25000").unwrap();
        fs::write(groups.join("cpu/cpu.cfs_period_us"), "100000").unwrap();
        fs::write(proc.join("self/cgroup"), "2:cpu,cpuacct:/host/container\n").unwrap();
        assert_eq!(sample_budget(&proc, &groups).0.cpu_millis, 250);
    }

    #[test]
    fn slots_follow_memory_and_cpu_with_safe_cap() {
        let sixteen_gib = 16 * (1 << 30);
        let sixty_four_gib = 64 * (1 << 30);
        assert_eq!(
            calculate_slots(Some(sixteen_gib), 16_000, 1, DEFAULT_MAX_CONCURRENCY),
            1
        );
        assert_eq!(
            calculate_slots(Some(sixty_four_gib), 16_000, 1, DEFAULT_MAX_CONCURRENCY),
            4
        );
        assert_eq!(calculate_slots(Some(sixty_four_gib), 16_000, 1, 1), 1);
    }
}
