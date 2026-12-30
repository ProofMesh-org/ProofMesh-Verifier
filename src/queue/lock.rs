use super::*;
use crate::fs_util::create_private_dir_all;
use fs4::{FileExt, TryLockError};
use std::fs::OpenOptions;
use std::thread;
use std::time::Instant;

const LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(5);

/// Closing the handle releases the lock, including on process exit. Never
/// unlink or replace the file: waiters may already have the same inode open.
pub(super) struct FileLockGuard {
    _file: fs::File,
}

impl FileLockGuard {
    pub(super) fn acquire(lock_path: &Path) -> Result<Self, QueueError> {
        if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            create_private_dir_all(parent).map_err(|e| {
                QueueError::Io(format!("create lock dir {}: {e}", parent.display()))
            })?;
        }
        let mut opts = OpenOptions::new();
        // Legacy PID markers are inert. Only the kernel decides ownership.
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let lock_error =
            |err| QueueError::Io(format!("acquire lock {}: {err}", lock_path.display()));
        let file = opts.open(lock_path).map_err(lock_error)?;
        let deadline = Instant::now() + LOCK_TIMEOUT;
        loop {
            match FileExt::try_lock(&file) {
                Ok(()) => return Ok(Self { _file: file }),
                Err(TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(QueueError::LockTimeout(lock_path.display().to_string()));
                    }
                    thread::sleep(LOCK_POLL_INTERVAL);
                }
                Err(TryLockError::Error(err)) => return Err(lock_error(err)),
            }
        }
    }
}
