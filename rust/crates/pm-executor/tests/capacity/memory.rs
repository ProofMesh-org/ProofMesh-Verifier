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
