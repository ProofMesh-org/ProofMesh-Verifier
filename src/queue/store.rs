use super::*;

impl QueueStore {
    pub fn in_state_dir(state_dir: &Path) -> Self {
        Self {
            queue_path: state_dir.join("queue.json"),
            lock_path: state_dir.join("queue.json.lock"),
            default_max_attempts: DEFAULT_MAX_ATTEMPTS,
            explicit_max_attempts: None,
            stale_lock_age: DEFAULT_STALE_LOCK_AGE,
            sweep_diagnostics: Default::default(),
            snapshots: Default::default(),
        }
    }

    pub fn with_max_attempts(state_dir: &Path, max_attempts: u32) -> Result<Self, QueueError> {
        if !(1..=MAX_ATTEMPTS_LIMIT).contains(&max_attempts) {
            return Err(QueueError::InvalidMaxAttempts(max_attempts));
        }
        Ok(Self {
            default_max_attempts: max_attempts,
            explicit_max_attempts: Some(max_attempts),
            ..Self::in_state_dir(state_dir)
        })
    }

    pub fn with_stale_lock_age(mut self, age: Duration) -> Self {
        self.stale_lock_age = age;
        self
    }

    pub fn queue_path(&self) -> &Path {
        &self.queue_path
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    pub(super) fn load_unlocked(&self) -> Result<std::sync::Arc<index::Snapshot>, QueueError> {
        if let Some(hit) = self.current_snapshot() {
            return Ok(hit);
        }
        let meta = match fs::metadata(&self.queue_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(self.index_snapshot(QueueState::new(self.default_max_attempts)?, None));
            }
            Err(err) => {
                return Err(QueueError::Io(format!(
                    "stat {}: {err}",
                    self.queue_path.display()
                )));
            }
        };
        if !meta.is_file() {
            return Err(QueueError::Io(format!(
                "{} is not a regular file",
                self.queue_path.display()
            )));
        }
        if meta.len() > MAX_QUEUE_FILE_BYTES {
            return Err(QueueError::CorruptState(format!(
                "{} ({} bytes) exceeds max file size {MAX_QUEUE_FILE_BYTES}",
                self.queue_path.display(),
                meta.len()
            )));
        }
        let (state, file) = self.read_snapshot(&meta)?;
        state.validate_invariants()?;
        if let Some(requested) = self.explicit_max_attempts {
            if state.max_attempts != requested {
                return Err(QueueError::MaxAttemptsMismatch {
                    existing: state.max_attempts,
                    requested,
                });
            }
        }
        Ok(self.index_snapshot(state, Some(file)))
    }

    /// Execute a read-only query under the cross-process lock.
    pub fn read<F, T>(&self, f: F) -> Result<T, QueueError>
    where
        F: FnOnce(&QueueState) -> Result<T, QueueError>,
    {
        let _guard = FileLockGuard::acquire(self.lock_path.clone(), self.stale_lock_age)?;
        let snapshot = self.load_unlocked()?;
        f(&snapshot.state)
    }

    /// Execute a mutating transaction under the cross-process lock. Persists
    /// atomically ONLY when `f` returns `Ok`.
    pub fn transact<F, T>(&self, f: F) -> Result<T, QueueError>
    where
        F: FnOnce(&mut QueueState) -> Result<T, QueueError>,
    {
        self.transact_maybe(|state| Ok((f(state)?, true)))
    }

    /// Like [`transact`](Self::transact), but persists only when the closure
    /// reports `changed = true`. A no-op read-modify cycle leaves `queue.json`
    /// byte-identical (no rewrite, no fsync) and does not advance the clock.
    pub fn transact_maybe<F, T>(&self, f: F) -> Result<T, QueueError>
    where
        F: FnOnce(&mut QueueState) -> Result<(T, bool), QueueError>,
    {
        self.transact_maybe_then(f, |_| {})
    }

    /// Run infallible sidecar cleanup only after a successful save, before
    /// another transaction can reuse a removed request ID.
    pub fn transact_maybe_then<F, T>(
        &self,
        f: F,
        committed: impl FnOnce(&T),
    ) -> Result<T, QueueError>
    where
        F: FnOnce(&mut QueueState) -> Result<(T, bool), QueueError>,
    {
        self.transact_maybe_with_rollback(f, committed, |_| {})
    }

    /// Like [`transact_maybe_then`](Self::transact_maybe_then), but also runs
    /// `on_save_error(&out)` while [`FileLockGuard`] is still held if persisting
    /// `queue.json` fails, allowing callers to remove newly written sidecars.
    pub fn transact_maybe_with_rollback<F, T>(
        &self,
        f: F,
        committed: impl FnOnce(&T),
        on_save_error: impl FnOnce(&T),
    ) -> Result<T, QueueError>
    where
        F: FnOnce(&mut QueueState) -> Result<(T, bool), QueueError>,
    {
        let _guard = FileLockGuard::acquire(self.lock_path.clone(), self.stale_lock_age)?;
        // A callback may mutate even on a no-op or error. Never expose its
        // speculative state to readers of the last committed snapshot.
        let mut state = self.load_unlocked()?.state.clone();
        let previous = snapshot::Baseline::capture(&state);
        let (out, changed) = f(&mut state)?;
        if changed {
            if let Err(err) = self.save_unlocked(state, previous) {
                on_save_error(&out);
                return Err(err);
            }
            committed(&out);
        }
        Ok(out)
    }
}
