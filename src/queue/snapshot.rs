//! Byte admission and diagnostic sidecars. All filesystem changes here run
//! under the queue lock. The atomic replacement of queue.json is the commit.

use super::*;
use crate::fs_util::atomic_write_bytes;
use crate::protocol::is_valid_sha256_hex;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::sync::Arc;

// Compact JSON, including commas. With 128-byte IDs, 20-digit timestamps,
// retry_same_worker and a digest entry, an attempt costs <= 462 bytes. A
// receipt repeats the request and its map key, plus < 512 bytes of metadata.
// The last attempt + receipt also cover the transient lease and resource.
const INLINE_JSON_BYTES: usize = 96;
const ATTEMPT_BYTES: u64 = 512;
const RECEIPT_EXTRA_BYTES: u64 = 512;
const JOB_GROWTH_BYTES: u64 = 128; // dispatch metadata, state and attempt counter
const WATERMARK_BYTES: u64 = 80; // four u64 clocks/counters

fn encode(value: &impl Serialize) -> Result<Vec<u8>, QueueError> {
    serde_json::to_vec(value).map_err(|e| QueueError::Io(format!("serialize queue: {e}")))
}

fn settlement_reserve(state: &QueueState) -> Result<u64, QueueError> {
    let mut bytes = WATERMARK_BYTES;
    let mut receipts = state.receipts.len();
    for job in state.jobs.values() {
        if !matches!(job.state, JobState::Queued | JobState::Leased) {
            continue;
        }
        receipts += 1;
        let remaining = state.max_attempts - job.attempts + u32::from(job.active_lease.is_some());
        bytes += JOB_GROWTH_BYTES
            + ATTEMPT_BYTES * u64::from(remaining)
            + RECEIPT_EXTRA_BYTES
            + (encode(&job.request)?.len() + job.request.request_id.len()) as u64;
    }
    if receipts > MAX_QUEUE_RECEIPTS {
        return Err(QueueError::CapacityExceeded("receipts"));
    }
    Ok(bytes)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Storage {
    directory: Option<Arc<Path>>,
    loaded_attempts: usize,
    pub(super) recheck_capacity: bool,
}

fn digest(detail: &str) -> String {
    hex::encode(Sha256::digest(detail.as_bytes()))
}

impl JobRecord {
    pub(super) fn validate_diagnostics(&self, receipt: Option<&Receipt>) -> Result<(), QueueError> {
        if self.diagnostics.len() > MAX_ATTEMPTS_LIMIT as usize {
            return Err(QueueError::CorruptState(
                "too many queue diagnostics".into(),
            ));
        }
        for (lease, hash) in &self.diagnostics {
            if !is_valid_sha256_hex(hash)
                || !self
                    .attempt_history
                    .iter()
                    .any(|a| a.lease_id == *lease && a.detail.is_none())
                || receipt.is_some_and(|r| r.lease_id == *lease && r.detail.is_some())
            {
                return Err(QueueError::CorruptState(
                    "invalid diagnostic reference".into(),
                ));
            }
        }
        Ok(())
    }

    fn load_detail(&self, hash: &str) -> Result<String, QueueError> {
        let directory = self
            .storage
            .directory
            .as_deref()
            .ok_or_else(|| QueueError::CorruptState("missing queue diagnostic store".into()))?;
        read_detail(directory, hash)
    }

    pub(super) fn restore_receipt_detail(&self, receipt: &mut Receipt) -> Result<(), QueueError> {
        if let Some(hash) = self.diagnostics.get(&receipt.lease_id) {
            receipt.detail = Some(self.load_detail(hash)?);
        }
        Ok(())
    }

    pub(super) fn restore_status_details(
        &self,
        view: &mut JobStatusView,
    ) -> Result<(), QueueError> {
        for attempt in &mut view.attempt_history {
            if let Some(hash) = self.diagnostics.get(&attempt.lease_id) {
                let detail = self.load_detail(hash)?;
                if let Some(r) = view
                    .receipt
                    .as_mut()
                    .filter(|r| r.lease_id == attempt.lease_id)
                {
                    r.detail = Some(detail.clone());
                }
                attempt.detail = Some(detail);
            }
        }
        Ok(())
    }

    fn stage_details(
        &mut self,
        mut receipt: Option<&mut Receipt>,
        pending: &mut BTreeMap<String, String>,
    ) -> Result<(), QueueError> {
        // Do not force a bulk migration or rewrite inline history on upgrade.
        for attempt in self
            .attempt_history
            .iter_mut()
            .skip(self.storage.loaded_attempts)
        {
            let Some(detail) = &attempt.detail else {
                continue;
            };
            if detail.len() <= INLINE_JSON_BYTES && encode(detail)?.len() <= INLINE_JSON_BYTES {
                continue;
            }
            if let Some(r) = receipt.as_mut().filter(|r| r.lease_id == attempt.lease_id) {
                if r.detail != attempt.detail {
                    return Err(QueueError::CorruptState("diagnostic mismatch".into()));
                }
                r.detail = None;
            }
            let hash = digest(detail);
            self.diagnostics
                .insert(attempt.lease_id.clone(), hash.clone());
            pending.insert(hash, attempt.detail.take().expect("detail was present"));
        }
        Ok(())
    }
}

fn check_directory(directory: &Path) -> Result<(), QueueError> {
    match fs::symlink_metadata(directory) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(QueueError::CorruptState(
            "invalid queue diagnostic directory".into(),
        )),
    }
}

fn read_detail(directory: &Path, hash: &str) -> Result<String, QueueError> {
    check_directory(directory)?;
    let invalid = || QueueError::CorruptState("invalid or missing queue diagnostic".into());
    let path = directory.join(hash);
    let meta = fs::symlink_metadata(&path).map_err(|_| invalid())?;
    if !meta.is_file() || meta.len() > MAX_DETAIL_LEN as u64 {
        return Err(invalid());
    }
    let mut detail = String::new();
    fs::File::open(path)
        .and_then(|f| {
            f.take(MAX_DETAIL_LEN as u64 + 1)
                .read_to_string(&mut detail)
        })
        .map_err(|_| invalid())?;
    if detail.len() > MAX_DETAIL_LEN || digest(&detail) != hash {
        return Err(invalid());
    }
    Ok(detail)
}

fn references(state: &QueueState) -> BTreeSet<String> {
    state
        .jobs
        .values()
        .flat_map(|job| job.diagnostics.values().cloned())
        .collect()
}

pub(super) struct Baseline {
    next_enqueue_seq: u64,
    live: BTreeSet<String>,
}

impl Baseline {
    pub(super) fn capture(state: &QueueState) -> Self {
        Self {
            next_enqueue_seq: state.next_enqueue_seq,
            live: references(state),
        }
    }
}

impl QueueStore {
    fn diagnostics_dir(&self) -> PathBuf {
        self.queue_path.with_file_name("queue-diagnostics")
    }

    pub(super) fn attach_diagnostics(&self, state: &mut QueueState) {
        let directory: Arc<Path> = self.diagnostics_dir().into();
        for job in state.jobs.values_mut() {
            job.storage.recheck_capacity = false;
            job.storage.loaded_attempts = job.attempt_history.len();
            if !job.diagnostics.is_empty() {
                job.storage.directory = Some(directory.clone());
            }
        }
    }

    pub(super) fn save_unlocked(
        &self,
        mut state: QueueState,
        previous: Baseline,
    ) -> Result<(), QueueError> {
        state.validate_invariants()?;
        let mut pending = BTreeMap::new();
        let mut admission = state.next_enqueue_seq != previous.next_enqueue_seq;
        for (id, job) in &mut state.jobs {
            admission |= job.storage.recheck_capacity;
            job.stage_details(state.receipts.get_mut(id), &mut pending)?;
        }
        // Only new admissions and unbounded decline growth must buy space.
        // Claims, completions and replays may spend a previous reservation,
        // including on legacy snapshots that predate byte admission.
        let mut bytes = encode(&state)?;
        bytes.push(b'\n');
        let reserve = if admission {
            settlement_reserve(&state)?
        } else {
            0
        };
        if bytes.len() as u64 + reserve > MAX_QUEUE_FILE_BYTES {
            return Err(QueueError::CapacityExceeded("queue_file_bytes"));
        }

        let directory = self.diagnostics_dir();
        let live = references(&state);
        check_directory(&directory)?;
        // Deduplication must not publish another receipt pointing to a
        // previously lost or damaged file.
        for hash in pending.keys().filter(|hash| previous.live.contains(*hash)) {
            read_detail(&directory, hash)?;
        }
        let write = || -> io::Result<()> {
            for (hash, detail) in &pending {
                if !previous.live.contains(hash) {
                    atomic_write_bytes(&directory.join(hash), detail.as_bytes())?;
                }
            }
            atomic_write_bytes(&self.queue_path, &bytes)
        };
        if let Err(error) = write() {
            for hash in pending.keys().filter(|hash| !previous.live.contains(*hash)) {
                let _ = fs::remove_file(directory.join(hash));
            }
            return Err(QueueError::Io(format!("write queue snapshot: {error}")));
        }

        // Never remove a shared diagnostic before the last reference commits.
        for hash in previous.live.difference(&live) {
            let _ = fs::remove_file(directory.join(hash));
        }
        self.sweep_diagnostics
            .call_once(|| sweep_orphans(&directory, &live));
        // The rename is already committed. If pinning fails, leave the old
        // inode in the cache. Its identity will force a reload on next use.
        #[cfg(unix)]
        if let Ok(file) = fs::File::open(&self.queue_path) {
            if let Ok(meta) = file.metadata() {
                self.index_snapshot(state, Some((file, meta)));
            }
        }
        Ok(())
    }
}

// A crash may leave a staged file or an obsolete one. Sweep on the first
// successful commit after restart, never on an idle poll.
fn sweep_orphans(directory: &Path, live: &BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let temporary = name
            .strip_prefix('.')
            .and_then(|n| n.split_once(".tmp-"))
            .is_some_and(|(hash, _)| is_valid_sha256_hex(hash));
        if (temporary || (is_valid_sha256_hex(name) && !live.contains(name)))
            && entry.file_type().is_ok_and(|t| t.is_file())
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}
