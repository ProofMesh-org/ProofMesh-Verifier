use super::*;
use crate::fs_util::create_private_dir_all;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub(super) static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
const LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(5);

pub(super) struct FileLockGuard {
    path: PathBuf,
}

impl FileLockGuard {
    #[cfg(target_os = "linux")]
    fn owner_is_alive(pid: u32) -> bool {
        Path::new("/proc").join(pid.to_string()).exists()
    }

    #[cfg(not(target_os = "linux"))]
    fn owner_is_alive(_pid: u32) -> bool {
        false
    }

    pub(super) fn try_reap_stale(lock_path: &Path, stale_age: Duration) -> bool {
        let Ok(meta) = fs::metadata(lock_path) else {
            return false;
        };
        let Ok(modified) = meta.modified() else {
            return false;
        };
        let Ok(elapsed) = modified.elapsed() else {
            return false;
        };
        if elapsed < stale_age {
            return false;
        }
        // A transaction may legitimately hold the lock longer than the
        // recovery age while compiling or fsyncing. Reaping by mtime alone
        // can let a second writer replace the lock and lose the first writer's
        // later snapshot. Old lock files without an owner marker remain
        // recoverable after the stale age.
        if let Ok(text) = fs::read_to_string(lock_path) {
            if let Some(pid) = text
                .strip_prefix("pid=")
                .and_then(|value| value.lines().next())
                .and_then(|value| value.trim().parse::<u32>().ok())
            {
                if Self::owner_is_alive(pid) {
                    return false;
                }
            }
        }
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let Some(name) = lock_path.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        // Atomically rename before unlinking so concurrent recoverers never unlink a fresh lock.
        let retired = lock_path.with_file_name(format!(
            ".{name}.stale-{}-{nanos}-{seq}",
            std::process::id()
        ));
        if fs::rename(lock_path, &retired).is_ok() {
            let _ = fs::remove_file(&retired);
            return true;
        }
        false
    }

    pub(super) fn acquire(lock_path: PathBuf, stale_age: Duration) -> Result<Self, QueueError> {
        if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            create_private_dir_all(parent).map_err(|e| {
                QueueError::Io(format!("create lock dir {}: {e}", parent.display()))
            })?;
        }
        let deadline = Instant::now() + LOCK_TIMEOUT;
        loop {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&lock_path) {
                Ok(mut file) => {
                    let _ = writeln!(file, "pid={}", std::process::id());
                    let _ = file.sync_all();
                    return Ok(Self { path: lock_path });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    if Self::try_reap_stale(&lock_path, stale_age) {
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(QueueError::LockTimeout(lock_path.display().to_string()));
                    }
                    thread::sleep(LOCK_POLL_INTERVAL);
                }
                Err(err) => {
                    return Err(QueueError::Io(format!(
                        "acquire lock {}: {err}",
                        lock_path.display()
                    )));
                }
            }
        }
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
