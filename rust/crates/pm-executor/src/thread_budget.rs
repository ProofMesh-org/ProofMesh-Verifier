//! Retry only an unchecked Lean runtime failure. Never re-run a proof diagnostic,
//! an arbitrary Lake build, a cancelled invocation or a job with a fresh deadline.
use crate::{probe::resource_failure, probe_classify::THREAD_LIMIT, Limits, Output, Termination};
use std::{
    fs,
    io::{self, Write},
    path::Path,
    process::ExitStatus,
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

// The runtime abort is one small ASCII line. Avoid allocating or scanning
// a large diagnostic on ordinary errors.
pub(crate) fn exhausted(status: &ExitStatus, diagnostic: &[u8]) -> bool {
    !status.success()
        && diagnostic.len() <= 256
        && resource_failure(status, &String::from_utf8_lossy(diagnostic)) == Some(THREAD_LIMIT)
}

pub(crate) fn run(
    threads: u16,
    limits: Limits,
    stop: &AtomicBool,
    mut invoke: impl FnMut(u16, Limits) -> io::Result<Output>,
) -> io::Result<Output> {
    let started = Instant::now();
    let mut first = invoke(threads, limits)?;
    let Termination::Exited(status) = &first.termination else {
        return Ok(first);
    };
    if !exhausted(status, &first.diagnostic) {
        return Ok(first);
    }
    let data = snapshot(Path::new("/proc"), Path::new("/sys/fs/cgroup"), threads);
    let _ = writeln!(io::stderr().lock(), "{data}");
    let remaining = Limits {
        timeout: limits.timeout.saturating_sub(started.elapsed()),
        output_bytes: limits.output_bytes.saturating_sub(first.diagnostic.len()),
        ..limits
    };
    if stop.load(Ordering::Acquire) {
        first.termination = Termination::Cancelled;
    } else if remaining.timeout.is_zero() {
        first.termination = Termination::TimedOut;
    } else if threads > 1 && remaining.output_bytes > 0 {
        // Discard the first diagnostic: only the new compiler may provide
        // version, axiom and source-location evidence for this attempt.
        let mut second = invoke(1, remaining)?;
        second.elapsed = started.elapsed();
        second.peak_rss_kb = second.peak_rss_kb.max(first.peak_rss_kb);
        return Ok(second);
    }
    Ok(first)
}

// Best-effort, after the child was reaped. RLIMIT_NPROC counts the real UID,
// not the cgroup. Neither value proves which resource was exhausted.
fn snapshot(proc: &Path, cgroups: &Path, threads: u16) -> serde_json::Value {
    let limits = fs::read_to_string(proc.join("self/limits")).unwrap_or_default();
    let soft = limits.lines().find_map(|line| {
        line.strip_prefix("Max processes")?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    });
    let groups = fs::read_to_string(proc.join("self/cgroup")).unwrap_or_default();
    let group = groups
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(|name| crate::capacity::visible_group(cgroups, name));
    let count = |file: &str| {
        fs::read_to_string(group.as_ref()?.join(file))
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()
    };
    serde_json::json!({
        "event": "lean_thread_limit",
        "threads": threads,
        "rlimit_nproc": soft,
        "pids_current": count("pids.current"),
        "pids_max": count("pids.max"),
    })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::{os::unix::process::ExitStatusExt, time::Duration};

    fn aborted() -> Output {
        Output {
            termination: Termination::Exited(ExitStatus::from_raw(libc::SIGABRT)),
            diagnostic: THREAD_LIMIT.as_bytes().to_vec(),
            elapsed: Duration::ZERO,
            peak_rss_kb: Some(123),
        }
    }

    #[test]
    fn one_retry_shares_time_output_and_memory_budgets() {
        let limits = Limits {
            timeout: Duration::from_secs(3),
            output_bytes: 4096,
            address_space_bytes: 123456,
        };
        let stop = AtomicBool::new(false);
        let mut attempts = vec![];
        let result = run(12, limits, &stop, |n, left| {
            attempts.push(n);
            if n == 1 {
                assert!(left.timeout < limits.timeout);
                assert_eq!(left.output_bytes, limits.output_bytes - THREAD_LIMIT.len());
                assert_eq!(left.address_space_bytes, limits.address_space_bytes);
            }
            Ok(aborted())
        })
        .unwrap();
        assert_eq!(attempts, [12, 1]);
        assert!(matches!(result.termination, Termination::Exited(_)));

        for case in ["cancel", "deadline", "no_output", "single"] {
            let stop = AtomicBool::new(false);
            let mut budget = limits;
            if case == "deadline" {
                budget.timeout = Duration::from_nanos(1);
            }
            if case == "no_output" {
                budget.output_bytes = THREAD_LIMIT.len();
            }
            let mut calls = 0;
            let result = run(
                if case == "single" { 1 } else { 4 },
                budget,
                &stop,
                |_, _| {
                    calls += 1;
                    if case == "cancel" {
                        stop.store(true, Ordering::Release);
                    }
                    Ok(aborted())
                },
            )
            .unwrap();
            assert_eq!(calls, 1, "{case}");
            assert_eq!(
                matches!(result.termination, Termination::Cancelled),
                case == "cancel"
            );
            assert_eq!(
                matches!(result.termination, Termination::TimedOut),
                case == "deadline"
            );
        }
    }

    #[test]
    fn retry_keeps_largest_known_peak_and_only_final_diagnostic() {
        let limits = Limits {
            timeout: Duration::from_secs(3),
            output_bytes: 4096,
            address_space_bytes: 123456,
        };
        let stop = AtomicBool::new(false);
        for (first, second, expected) in [
            (Some(91), Some(37), Some(91)),
            (Some(37), Some(91), Some(91)),
            (Some(91), None, Some(91)),
            (None, Some(37), Some(37)),
            (None, None, None),
        ] {
            let mut attempts = vec![];
            let result = run(12, limits, &stop, |threads, _| {
                attempts.push(threads);
                if threads == 12 {
                    return Ok(Output {
                        peak_rss_kb: first,
                        ..aborted()
                    });
                }
                Ok(Output {
                    termination: Termination::Exited(ExitStatus::from_raw(0)),
                    diagnostic: b"retry".to_vec(),
                    elapsed: Duration::ZERO,
                    peak_rss_kb: second,
                })
            })
            .unwrap();
            assert_eq!(attempts, [12, 1]);
            assert!(matches!(result.termination, Termination::Exited(s) if s.success()));
            assert_eq!(result.diagnostic.as_slice(), b"retry");
            assert_eq!(result.peak_rss_kb, expected, "{first:?} then {second:?}");
        }
    }

    #[test]
    fn local_snapshot_only_includes_numeric_counters() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir(root.join("self")).unwrap();
        fs::create_dir(root.join("group")).unwrap();
        fs::write(
            root.join("self/limits"),
            "Max processes  120  200  processes\n",
        )
        .unwrap();
        fs::write(root.join("self/cgroup"), "0::/group\n").unwrap();
        fs::write(root.join("group/pids.current"), "41\n").unwrap();
        fs::write(root.join("group/pids.max"), "64\n").unwrap();
        let data = snapshot(root, root, 12);
        assert_eq!(
            data,
            serde_json::json!({"event":"lean_thread_limit", "threads":12,
            "rlimit_nproc":120,"pids_current":41,"pids_max":64})
        );
        fs::write(
            root.join("self/limits"),
            "Max processes unlimited unlimited processes",
        )
        .unwrap();
        fs::write(root.join("group/pids.max"), "max").unwrap();
        fs::remove_file(root.join("group/pids.current")).unwrap();
        let data = snapshot(root, root, 1);
        for key in ["rlimit_nproc", "pids_current", "pids_max"] {
            assert!(data[key].is_null());
        }
    }
}
