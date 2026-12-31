//! Best-effort host-side measurement of Lean behind Bubblewrap or Lake.
//! Missing procfs access must never change a verifier outcome.

use std::{
    fs::{self, File},
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, MetadataExt},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const SAMPLE_INTERVAL: Duration = Duration::from_millis(25);
const SCAN_BUDGET: usize = 64;

type Executable = (u64, u64);

fn executable(path: &Path) -> Option<Executable> {
    let meta = fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

pub(super) struct ProbePeak {
    root: u32,
    target: Option<Executable>,
    next: Instant,
    probe: Option<(u32, File)>,
    peak: Option<u64>,
}

impl ProbePeak {
    pub(super) fn new(root: u32, lean: &Path) -> Self {
        Self {
            root,
            target: executable(lean),
            next: Instant::now(),
            probe: None,
            peak: None,
        }
    }

    pub(super) fn poll(&mut self) {
        if Instant::now() >= self.next {
            self.sample();
            self.next = Instant::now() + SAMPLE_INTERVAL;
        }
    }

    pub(super) fn sample(&mut self) {
        let Some(target) = self.target else { return };
        if self.probe.is_none() {
            let mut budget = SCAN_BUDGET;
            self.probe = find_probe(self.root, None, target, &mut budget);
        }
        // Keep the original handle even after exit. Reopening by number could
        // bind to a reused PID, or to a later helper under the same wrapper.
        if let Some((pid, status)) = &self.probe {
            let Some(actual) = executable(Path::new(&format!("/proc/{pid}/exe"))) else {
                return;
            };
            if actual != target {
                // A configured launcher can exec a different program under
                // the same PID. Do not report the launcher's small peak.
                self.target = None;
                self.peak = None;
                return;
            }
            let mut buf = [0; 2048];
            if let Ok(n) = status.read_at(&mut buf, 0) {
                self.peak = self.peak.max(high_water_kib(&buf[..n]));
            }
        }
    }

    pub(super) fn kib(&self) -> Option<u64> {
        self.peak
    }
}

fn field<'a>(status: &'a [u8], name: &[u8]) -> Option<&'a str> {
    // A task name need not be UTF-8. Decode only the numeric line of interest.
    let value = status
        .split(|b| *b == b'\n')
        .find_map(|line| line.strip_prefix(name))?;
    std::str::from_utf8(value).ok().map(str::trim)
}

fn high_water_kib(status: &[u8]) -> Option<u64> {
    // Linux labels these 1024-byte units "kB".
    let value = field(status, b"VmHWM:")?.strip_suffix(" kB")?;
    value.trim().parse().ok().filter(|&kb| kb > 0)
}

fn is_stdin_probe(cmdline: &[u8]) -> bool {
    // The primary probe always passes --stdin as its final argument.
    cmdline.ends_with(b"\0--stdin\0")
}

fn matches_probe(dir: &Path, target: Executable) -> bool {
    if executable(&dir.join("exe")) != Some(target) {
        return false;
    }
    let mut buf = [0; 8192];
    File::open(dir.join("cmdline"))
        .and_then(|f| f.read_at(&mut buf, 0))
        .is_ok_and(|n| is_stdin_probe(&buf[..n]))
}

fn find_probe(
    pid: u32,
    parent: Option<u32>,
    target: Executable,
    budget: &mut usize,
) -> Option<(u32, File)> {
    *budget = budget.checked_sub(1)?;
    // Anchor every lookup to one proc directory. The wrapper itself is kept
    // unreaped by Job. Its descendants can disappear during discovery.
    let dir = File::open(format!("/proc/{pid}")).ok()?;
    let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let status = File::open(path.join("status")).ok()?;
    if let Some(parent) = parent {
        let mut buf = [0; 512];
        let n = status.read_at(&mut buf, 0).ok()?;
        if field(&buf[..n], b"PPid:")?.parse::<u32>().ok()? != parent {
            return None;
        }
    }
    if matches_probe(&path, target) {
        return Some((pid, status));
    }
    // A Lake worker thread can spawn Lean. Bound both thread and process
    // visits, and inspect only this job's children, never all of /proc.
    for task in fs::read_dir(path.join("task")).ok()? {
        *budget = budget.checked_sub(1)?;
        let Ok(task) = task else { continue };
        let Ok(children) = File::open(task.path().join("children")) else {
            continue;
        };
        let mut buf = [0; 1024];
        let Ok(n) = children.read_at(&mut buf, 0) else {
            continue;
        };
        let Ok(list) = std::str::from_utf8(&buf[..n]) else {
            continue;
        };
        // procfs terminates each PID with a space. Ignore a truncated tail.
        for id in list
            .split_inclusive(' ')
            .filter_map(|s| s.strip_suffix(' '))
        {
            if *budget == 0 {
                return None;
            }
            let Ok(child) = id.parse() else { continue };
            if let Some(found) = find_probe(child, Some(pid), target, budget) {
                // Reject a chain whose intermediate parent died and whose
                // numeric PID might have been reused during the walk.
                return path.join("status").exists().then_some(found);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_a_valid_high_water_mark_in_kib() {
        let status = b"Name:\t\xff\nPPid:\t123\nVmHWM:\t 8074032 kB\nVmRSS:\t12 kB\n";
        assert_eq!(field(status, b"PPid:"), Some("123"));
        assert_eq!(high_water_kib(status), Some(8_074_032));
        for invalid in [
            "VmRSS: 105 kB",
            "VmHWM: 0 kB",
            "VmHWM: 22",
            "VmHWM: 7 MB",
            "VmHWM: -1 kB",
        ] {
            assert_eq!(high_water_kib(invalid.as_bytes()), None);
        }
    }

    #[test]
    fn distinguishes_the_stdin_probe_from_other_lean_invocations() {
        assert!(is_stdin_probe(b"/bin/lean\0-j\x004\0--stdin\0"));
        assert!(!is_stdin_probe(b"/bin/lean\0--version\0"));
        assert!(!is_stdin_probe(b"/bin/lean\0--stdin-extra\0"));
    }
}
