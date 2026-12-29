//! One validated, immutable snapshot shared by clones of a store. The queue
//! file remains the only durable index. Writers commit by atomic rename under
//! FileLockGuard. A matching stat is the observation point for queries which
//! need neither sidecars nor a write. All other operations still take the lock.

use super::*;
use std::io::Read;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub(super) struct Cache(Arc<Mutex<Option<Arc<Snapshot>>>>);

impl fmt::Debug for Cache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Cache")
    }
}

pub(super) struct Snapshot {
    pub(super) state: QueueState,
    // Keeping the old inode open prevents reuse even across multiple
    // same-length replacements with identical timestamps.
    file: Option<(fs::File, fs::Metadata)>,
    leases: BTreeMap<String, Vec<u64>>,
    first_expiry: Option<u64>,
    queued: bool,
}

impl Snapshot {
    fn matches(&self, path: &Path) -> bool {
        match (&self.file, fs::metadata(path)) {
            (None, Err(e)) => e.kind() == io::ErrorKind::NotFound,
            #[cfg(unix)]
            (Some((_, old)), Ok(new)) => {
                use std::os::unix::fs::MetadataExt;
                old.dev() == new.dev()
                    && old.ino() == new.ino()
                    && old.len() == new.len()
                    && old.ctime() == new.ctime()
                    && old.ctime_nsec() == new.ctime_nsec()
                    && old.mtime() == new.mtime()
                    && old.mtime_nsec() == new.mtime_nsec()
            }
            // Never trust size and timestamps alone on other platforms.
            _ => false,
        }
    }
}

impl QueueStore {
    pub(super) fn current_snapshot(&self) -> Option<Arc<Snapshot>> {
        let snapshot = self.snapshots.0.lock().unwrap().clone()?;
        if self
            .explicit_max_attempts
            .is_some_and(|n| n != snapshot.state.max_attempts)
        {
            return None;
        }
        snapshot.matches(&self.queue_path).then_some(snapshot)
    }

    pub(super) fn read_snapshot(
        &self,
        meta: &fs::Metadata,
    ) -> Result<(QueueState, (fs::File, fs::Metadata)), QueueError> {
        let read_error = |e| QueueError::Io(format!("read {}: {e}", self.queue_path.display()));
        let file = fs::File::open(&self.queue_path).map_err(read_error)?;
        let stamp = file.metadata().map_err(read_error)?;
        let mut raw = Vec::with_capacity(meta.len() as usize);
        (&file)
            .take(MAX_QUEUE_FILE_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(read_error)?;
        if raw.len() as u64 > MAX_QUEUE_FILE_BYTES {
            return Err(QueueError::CorruptState("queue file too large".into()));
        }
        let state = serde_json::from_slice(&raw).map_err(|e| {
            QueueError::CorruptState(format!("parse {}: {e}", self.queue_path.display()))
        })?;
        Ok((state, (file, stamp)))
    }

    // Called only under FileLockGuard, after validation or a successful save.
    pub(super) fn index_snapshot(
        &self,
        mut state: QueueState,
        file: Option<(fs::File, fs::Metadata)>,
    ) -> Arc<Snapshot> {
        self.attach_diagnostics(&mut state);
        let mut leases = BTreeMap::<String, Vec<u64>>::new();
        let mut queued = false;
        let mut first_expiry = None;
        for job in state.jobs.values() {
            queued |= job.state == JobState::Queued;
            if let Some(lease) = &job.active_lease {
                leases
                    .entry(lease.worker_id.clone())
                    .or_default()
                    .push(lease.expires_at);
                first_expiry = Some(lease.expires_at.min(first_expiry.unwrap_or(u64::MAX)));
            }
        }
        let snapshot = Arc::new(Snapshot {
            state,
            file,
            leases,
            first_expiry,
            queued,
        });
        if cfg!(unix) || snapshot.file.is_none() {
            // Release the old queue, potentially thousands of records, after
            // dropping the mutex that readers need to copy the current Arc.
            let previous = self.snapshots.0.lock().unwrap().replace(snapshot.clone());
            drop(previous);
        }
        snapshot
    }

    /// A missing formal ID can fall through to the draft queue without a lock.
    /// Formal IDs always win collisions. Keep the lock for diagnostics, signing
    /// and every other sidecar read made by the callback.
    pub fn read_status<T>(
        &self,
        request_id: &str,
        f: impl FnOnce(JobStatusView) -> Result<T, QueueError>,
    ) -> Result<T, QueueError> {
        if is_valid_identifier(request_id)
            && self
                .current_snapshot()
                .is_some_and(|s| !s.state.jobs.contains_key(request_id))
        {
            return Err(QueueError::UnknownJob(request_id.into()));
        }
        self.read(|q| f(q.status(request_id)?))
    }

    /// Count leases at query time, including after a cold or contended load.
    pub fn active_count_for_worker(
        &self,
        worker: &str,
        now: impl FnOnce() -> u64,
    ) -> Result<u64, QueueError> {
        let snapshot = match self.current_snapshot() {
            Some(s) => s,
            None => {
                let _guard = FileLockGuard::acquire(self.lock_path.clone(), self.stale_lock_age)?;
                self.load_unlocked()?
            }
        };
        let t = now();
        Ok(snapshot
            .leases
            .get(worker)
            .into_iter()
            .flatten()
            .filter(|&&expiry| expiry > t)
            .count() as u64)
    }

    /// A draft can skip the durable read when there is neither a queued
    /// formal job to reserve for nor a lease to charge against capacity/fairness.
    pub fn dispatch_idle(&self) -> bool {
        self.current_snapshot()
            .is_some_and(|s| !s.queued && s.leases.is_empty())
    }

    /// False only for a verified idle snapshot. Queued jobs (including expired
    /// dispatch deadlines), expired leases and cache misses all require the
    /// normal transaction with its full eligibility and admission checks.
    pub fn claim_may_change(&self, now: u64) -> bool {
        self.current_snapshot()
            .is_none_or(|s| s.queued || s.first_expiry.is_some_and(|t| t <= now))
    }
}
