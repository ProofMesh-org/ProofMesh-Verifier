use super::{normalize_member_key, QuarantineRecord, QuarantineStore, UnquarantineResult};
use pm_verifier_contract::queue::QueueError;
use std::collections::BTreeSet;

impl QuarantineStore {
    /// Quarantine a worker (and its member_id across all sibling PATs) in memory
    /// and persist to disk. Disk I/O errors fail closed: in-memory quarantine
    /// and pending callbacks are NEVER rolled back, and `dirty` is set so
    /// subsequent passes retry disk persistence.
    pub fn quarantine(
        &self,
        record: QuarantineRecord,
        queue_host_callback: bool,
    ) -> Result<(), QueueError> {
        let mut guard = self.state.lock().unwrap();
        let worker_id = record.worker_id.clone();
        if let Some(prev) = guard.workers.get(&worker_id) {
            if let Some(prev_key) = prev.member_id.as_deref().and_then(normalize_member_key) {
                if let Some(set) = guard.member_index.get_mut(&prev_key) {
                    set.remove(&worker_id);
                    if set.is_empty() {
                        guard.member_index.remove(&prev_key);
                    }
                }
            }
        }
        if let Some(key) = record.member_id.as_deref().and_then(normalize_member_key) {
            guard
                .member_index
                .entry(key)
                .or_default()
                .insert(worker_id.clone());
        }
        if queue_host_callback {
            guard
                .pending_host_callbacks
                .insert(worker_id.clone(), record.clone());
        }
        guard.workers.insert(worker_id, record);
        let res = Self::flush_locked(&self.path, &mut guard);
        if res.is_err() {
            // Fail closed: keep worker/member quarantined in memory and retry flush later.
            guard.dirty = true;
        }
        drop(guard);
        self.callback_notify.notify_one();
        res
    }

    /// Remove quarantine for a single worker or an entire member (`member_id`
    /// or `all_member_workers = true`). Rolls back in-memory state on disk
    /// persistence error (fail-closed: never lift quarantine if disk write fails).
    pub fn unquarantine(
        &self,
        worker_id: Option<&str>,
        member_id: Option<&str>,
        all_member_workers: bool,
    ) -> Result<UnquarantineResult, QueueError> {
        let mut guard = self.state.lock().unwrap();
        let target_member = if let Some(m) = member_id.and_then(normalize_member_key) {
            Some(m)
        } else if all_member_workers {
            worker_id
                .and_then(|wid| guard.workers.get(wid))
                .and_then(|rec| rec.member_id.as_deref())
                .and_then(normalize_member_key)
        } else {
            None
        };

        let mut to_remove = BTreeSet::new();
        if let Some(ref mkey) = target_member {
            if let Some(wids) = guard.member_index.get(mkey) {
                for wid in wids {
                    to_remove.insert(wid.clone());
                }
            }
        }
        if let Some(wid) = worker_id {
            if guard.workers.contains_key(wid) {
                to_remove.insert(wid.to_owned());
            }
        }
        if to_remove.is_empty() {
            return Ok(UnquarantineResult {
                removed_workers: Vec::new(),
                remaining_member_workers: 0,
            });
        }

        let prev_workers = guard.workers.clone();
        let prev_member_index = guard.member_index.clone();
        let prev_pending = guard.pending_host_callbacks.clone();
        let prev_dirty = guard.dirty;

        let mut single_removed_member: Option<String> = None;
        for wid in &to_remove {
            if let Some(rec) = guard.workers.remove(wid) {
                if let Some(mkey) = rec.member_id.as_deref().and_then(normalize_member_key) {
                    if target_member.is_none() {
                        single_removed_member = Some(mkey.clone());
                    }
                    if let Some(set) = guard.member_index.get_mut(&mkey) {
                        set.remove(wid);
                        if set.is_empty() {
                            guard.member_index.remove(&mkey);
                        }
                    }
                }
            }
            guard.pending_host_callbacks.remove(wid);
        }

        let remaining_member_workers = single_removed_member
            .as_deref()
            .and_then(|mkey| guard.member_index.get(mkey))
            .map_or(0, BTreeSet::len);

        if let Err(err) = Self::flush_locked(&self.path, &mut guard) {
            // Fail closed: restore quarantine if unquarantine cannot persist.
            guard.workers = prev_workers;
            guard.member_index = prev_member_index;
            guard.pending_host_callbacks = prev_pending;
            guard.dirty = prev_dirty;
            return Err(err);
        }
        Ok(UnquarantineResult {
            removed_workers: to_remove.into_iter().collect(),
            remaining_member_workers,
        })
    }
}
