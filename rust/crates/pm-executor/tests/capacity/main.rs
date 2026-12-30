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

// Keep the test names at the root of the capacity target.
include!("memory.rs");
include!("reservations.rs");
