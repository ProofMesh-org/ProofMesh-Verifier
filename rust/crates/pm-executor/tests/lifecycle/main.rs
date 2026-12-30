#![cfg(target_os = "linux")]
use pm_executor::{
    run, run_cache_build, run_trusted_probe, LeanProbe, Limits, ProbeOutcome, Termination,
};
use pm_verifier_domain::ExecutionClass;
use std::{
    ffi::OsStr,
    fs,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Barrier,
    },
    thread,
    time::{Duration, Instant},
};

fn limits() -> Limits {
    Limits {
        timeout: Duration::from_secs(5),
        output_bytes: 4096,
        address_space_bytes: 8 << 30,
    }
}
fn shell(script: &str) -> [&OsStr; 2] {
    [OsStr::new("-c"), OsStr::new(script)]
}
fn wait_until(mut predicate: impl FnMut() -> bool) {
    let start = Instant::now();
    while !predicate() {
        assert!(start.elapsed() < Duration::from_secs(5));
        thread::sleep(Duration::from_millis(5));
    }
}
fn alive(pid: &str) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|s| !s.rsplit_once(") ").unwrap().1.starts_with('Z'))
}

include!("limits.rs");
include!("process_cleanup.rs");
include!("cache_build.rs");
include!("probes.rs");
