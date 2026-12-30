#![cfg(target_os = "linux")]
use pm_executor::capacity::{
    sample_memory, AdmissionError, MemoryPressure, MemorySample, ReservationLedger, ResourceBudget,
    ResourceNeed,
};
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};
const GIB: u64 = 1 << 30;
fn write(base: &Path, name: &str, value: impl ToString) {
    let path = base.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, value.to_string()).unwrap();
}
fn fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let p = root.path();
    write(p, "proc/self/cgroup", "0::/worker\n");
    write(
        p,
        "proc/meminfo",
        "MemTotal: 33554432 kB\nMemAvailable: 16777216 kB\n",
    );
    write(p, "groups/worker/memory.max", 8 * GIB);
    write(p, "groups/worker/memory.current", 7 * GIB);
    root
}
fn sample(p: &Path) -> MemorySample {
    sample_memory(&p.join("proc"), &p.join("groups"))
}
#[test]
fn reclaimable_cache_needs_three_spaced_samples() {
    let root = fixture();
    let p = root.path();
    let mut state = MemoryPressure::default();
    let start = Instant::now();
    write(
        p,
        "groups/worker/memory.stat",
        format!("inactive_file 0\nactive_file {}", 4 * GIB),
    );
    assert_eq!(state.update(start, || sample(p)).available_bytes, Some(GIB));
    assert!(state.paused());
    write(
        p,
        "groups/worker/memory.stat",
        format!("inactive_file {}", 4 * GIB),
    );
    for n in 1..=3 {
        let t = start + Duration::from_secs(n);
        assert_eq!(state.update(t, || sample(p)).available_bytes, Some(5 * GIB));
        assert_eq!(state.paused(), n < 3);
    }
}
#[test]
fn host_and_ancestor_headroom() {
    let root = fixture();
    let p = root.path();
    write(
        p,
        "proc/meminfo",
        "MemTotal: 33554432 kB\nMemAvailable: 3145728 kB",
    );
    write(
        p,
        "groups/worker/memory.stat",
        format!("inactive_file {}", 5 * GIB),
    );
    write(p, "groups/memory.max", 12 * GIB);
    write(p, "groups/memory.current", 11 * GIB);
    write(
        p,
        "groups/memory.stat",
        format!("inactive_file {}", 3 * GIB),
    );
    let s = sample(p);
    assert_eq!(s.total_bytes, Some(8 * GIB));
    assert_eq!(s.cgroup_remaining_bytes, Some(4 * GIB));
    assert_eq!(s.available_bytes, Some(3 * GIB));
}
#[test]
fn missing_or_invalid_stats_use_raw_usage() {
    let root = fixture();
    let p = root.path();
    assert_eq!(sample(p).available_bytes, Some(GIB));
    write(p, "groups/worker/memory.stat", "inactive_file unavailable");
    assert_eq!(sample(p).available_bytes, Some(GIB));
}
#[test]
fn clamps_reclaimed_cache() {
    let root = fixture();
    let p = root.path();
    write(p, "groups/worker/memory.current", GIB);
    write(
        p,
        "groups/worker/memory.stat",
        format!("inactive_file {}", 3 * GIB),
    );
    assert_eq!(sample(p).available_bytes, Some(8 * GIB));
}
#[test]
fn hybrid_prefers_explicit_v1_memory() {
    let root = fixture();
    let p = root.path();
    write(
        p,
        "proc/self/cgroup",
        "0::/\n5:blkio:/worker\n4:memory:/worker\n",
    );
    write(p, "groups/memory/worker/memory.limit_in_bytes", 8 * GIB);
    write(p, "groups/memory/worker/memory.usage_in_bytes", 7 * GIB);
    write(p, "groups/memory/worker/memory.oom_control", "oom_kill 2");
    let s = sample(p);
    assert_eq!(s.total_bytes, Some(8 * GIB));
    assert_eq!(s.available_bytes, Some(GIB));
    assert_eq!(s.cgroup_oom_kill, Some(2));
}

#[test]
fn missing_or_low_reading_breaks_recovery_streak() {
    let mut pressure = MemoryPressure::default();
    let start = Instant::now();
    for (second, available) in [
        Some(3 * GIB),
        Some(3 * GIB - 1),
        Some(4 * GIB),
        None,
        Some(4 * GIB),
        Some(3 * GIB),
        Some(7 * GIB / 2),
        Some(7 * GIB / 2),
        Some(7 * GIB / 2),
    ]
    .into_iter()
    .enumerate()
    {
        pressure.update(start + Duration::from_secs(second as u64), || {
            MemorySample {
                available_bytes: available,
                ..Default::default()
            }
        });
        assert_eq!(pressure.paused(), (1..8).contains(&second));
    }
}

#[test]
fn subsecond_bad_sample_pauses_immediately() {
    let mut pressure = MemoryPressure::default();
    let start = Instant::now();
    pressure.update(start, || MemorySample {
        available_bytes: Some(4 * GIB),
        ..Default::default()
    });
    pressure.update(start + Duration::from_millis(100), || MemorySample {
        available_bytes: Some(2 * GIB),
        ..Default::default()
    });
    assert!(pressure.paused());
    pressure.update(start + Duration::from_millis(200), || {
        MemorySample::default()
    });
    assert!(pressure.paused());
    assert_eq!(pressure.recovery_samples(), 0);
}

#[test]
fn ledger_atomically_guards_last_slot_and_releases_once() {
    use std::sync::{Arc, Barrier};
    let ledger = ReservationLedger::new(ResourceBudget {
        cpu_millis: 1000,
        memory_bytes: 8 * GIB,
        slots: 1,
    });
    let barrier = Arc::new(Barrier::new(3));
    let mut joins = Vec::new();
    for _ in 0..2 {
        let ledger = ledger.clone();
        let barrier = barrier.clone();
        joins.push(std::thread::spawn(move || {
            barrier.wait();
            ledger.try_reserve(
                ResourceNeed {
                    cpu_millis: 500,
                    memory_bytes: 2 * GIB,
                },
                Some(4 * GIB),
            )
        }));
    }
    barrier.wait();
    let results: Vec<_> = joins.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(ledger.used().2, 1);
    drop(results);
    assert_eq!(ledger.used(), (0, 0, 0));
    assert!(matches!(
        ledger.try_reserve(
            ResourceNeed {
                cpu_millis: 500,
                memory_bytes: 2 * GIB
            },
            Some(3 * GIB - 1)
        ),
        Err(AdmissionError::DynamicMemory)
    ));
}

#[test]
fn ledger_checks_cpu_memory_and_slot_count_under_one_lock() {
    let ledger = ReservationLedger::new(ResourceBudget {
        cpu_millis: 1500,
        memory_bytes: 8 * GIB,
        slots: 2,
    });
    let first = ledger
        .try_reserve(
            ResourceNeed {
                cpu_millis: 1000,
                memory_bytes: 3 * GIB,
            },
            Some(8 * GIB),
        )
        .unwrap();
    assert!(matches!(
        ledger.try_reserve(
            ResourceNeed {
                cpu_millis: 600,
                memory_bytes: GIB
            },
            Some(8 * GIB)
        ),
        Err(AdmissionError::Cpu)
    ));
    let second = ledger
        .try_reserve(
            ResourceNeed {
                cpu_millis: 500,
                memory_bytes: 4 * GIB,
            },
            Some(8 * GIB),
        )
        .unwrap();
    assert!(matches!(
        ledger.try_reserve(
            ResourceNeed {
                cpu_millis: 1,
                memory_bytes: GIB
            },
            Some(8 * GIB)
        ),
        Err(AdmissionError::NoSlots)
    ));
    drop(first);
    drop(second);
    assert_eq!(ledger.available_slots(), 2);
}

#[test]
fn ledger_handles_4_8_16_32_gib_budgets_and_external_downgrade() {
    for gib in [4, 8, 16, 32] {
        let ledger = ReservationLedger::new(ResourceBudget {
            cpu_millis: 4000,
            memory_bytes: gib * GIB,
            slots: 1,
        });
        let need_bytes = (gib / 2) * GIB;
        let reservation = ledger
            .try_reserve(
                ResourceNeed {
                    cpu_millis: 1000,
                    memory_bytes: need_bytes,
                },
                Some(gib * GIB),
            )
            .unwrap();
        assert_eq!(ledger.remaining_memory_bytes(), gib * GIB - need_bytes);
        drop(reservation);
        assert_eq!(ledger.available_slots(), 1);
    }
    let ledger = ReservationLedger::new(ResourceBudget {
        cpu_millis: 4000,
        memory_bytes: 16 * GIB,
        slots: 2,
    });
    let held = ledger
        .try_reserve(
            ResourceNeed {
                cpu_millis: 1000,
                memory_bytes: 6 * GIB,
            },
            Some(12 * GIB),
        )
        .unwrap();
    ledger.update_budget(ResourceBudget {
        cpu_millis: 500,
        memory_bytes: 4 * GIB,
        slots: 1,
    });
    assert_eq!(ledger.available_slots(), 0);
    assert!(matches!(
        ledger.try_reserve(
            ResourceNeed {
                cpu_millis: 100,
                memory_bytes: GIB
            },
            Some(8 * GIB)
        ),
        Err(AdmissionError::NoSlots)
    ));
    drop(held);
    assert_eq!(ledger.used(), (0, 0, 0));
}

#[test]
fn adjustment_deducts_only_unrealized_commitments() {
    let ledger = ReservationLedger::new(ResourceBudget {
        cpu_millis: 2000,
        memory_bytes: 16 * GIB,
        slots: 2,
    });
    let need = |gib| ResourceNeed {
        cpu_millis: 500,
        memory_bytes: gib * GIB,
    };
    let mut a = ledger.try_reserve(need(5), Some(10 * GIB)).unwrap();
    a.fulfill_bytes(4 * GIB).unwrap();
    let b = ledger.try_reserve(need(2), Some(4 * GIB)).unwrap();
    a.adjust(need(6), Some(5 * GIB)).unwrap();
    assert_eq!(
        a.adjust(need(7), Some(5 * GIB)),
        Err(AdmissionError::DynamicMemory)
    );
    assert_eq!(ledger.used(), (1000, 8 * GIB, 2));
    drop((a, b));
}

#[test]
fn cgroup_free_cannot_replace_a_failed_system_sample() {
    let root = fixture();
    write(root.path(), "proc/meminfo", "MemTotal: 8388608 kB");
    assert_eq!(sample(root.path()).available_bytes, None);
    write(root.path(), "proc/meminfo", "MemAvailable: 8388608 kB");
    assert_eq!(sample(root.path()).total_bytes, None);
    write(root.path(), "groups/worker/memory.current", "invalid");
    assert!(sample(root.path()).cgroup_read_error);
}

#[test]
fn subsecond_dip_interrupts_recovery() {
    let mut state = MemoryPressure::default();
    let now = Instant::now();
    for (ms, mib) in [
        (0, 2000_u64),
        (1000, 4000),
        (2000, 4000),
        (2500, 3300),
        (3000, 4000),
    ] {
        state.update(now + Duration::from_millis(ms), || MemorySample {
            available_bytes: Some(mib << 20),
            ..Default::default()
        });
        assert!(state.paused());
    }
}

#[test]
fn personal_slot_includes_resident_and_process_overhead() {
    for gib in [8u64, 16] {
        let (heap, threads) = pm_executor::settings::Options::default()
            .with_preset("node")
            .unwrap()
            .slot(&format!("{gib}g"), 1, None)
            .unwrap();
        let need = pm_executor::resources::lean_need(threads, heap, 1000);
        assert!(need.memory_bytes + GIB < gib * GIB);
        if gib == 16 {
            assert!(heap >= 8192);
        }
    }
}

#[test]
fn displaced_poll_keeps_its_slot_and_must_reacquire_before_start() {
    let ledger = ReservationLedger::new(ResourceBudget {
        cpu_millis: 2000,
        memory_bytes: 8 * GIB,
        slots: 2,
    });
    let minimum = ResourceNeed {
        cpu_millis: 1000,
        memory_bytes: GIB,
    };
    let full = ResourceNeed {
        cpu_millis: 2000,
        memory_bytes: 7 * GIB,
    };
    let mut job = ledger.try_reserve(minimum, Some(8 * GIB)).unwrap();
    let mut peer = ledger.try_reserve(minimum, Some(8 * GIB)).unwrap();
    peer.set_waiting_for_claim(true);
    assert_eq!(
        job.adjust(full, Some(7 * GIB)),
        Err(AdmissionError::DynamicMemory)
    );
    assert_eq!(ledger.used(), (2000, 2 * GIB, 2));
    job.adjust(full, Some(8 * GIB)).unwrap();
    assert_eq!(ledger.used(), (2000, 7 * GIB, 2));
    peer.set_waiting_for_claim(false);
    assert_eq!(
        peer.adjust(minimum, Some(8 * GIB)),
        Err(AdmissionError::Cpu)
    );
    assert_eq!(ledger.used(), (2000, 7 * GIB, 2));
    drop(job);
    peer.adjust(minimum, Some(8 * GIB)).unwrap();
    assert_eq!(ledger.used(), (1000, GIB, 1));
}
