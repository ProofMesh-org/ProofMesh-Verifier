//! Persistent zero-millisecond worker & member quarantine store
//! (`state_dir/quarantined.json`) with durable Host callback outbox.
//!
//! When a worker reports `Outcome::Passed` on a provably-failing negative
//! canary, both its `worker_id` and its `member_id` (case-insensitive) are
//! quarantined immediately in memory and atomically persisted on disk (0600,
//! symlink-safe). Disk persistence errors fail closed (in-memory quarantine
//! is NEVER rolled back and is retried on disk flush), and Host PAT demotion
//! notifications persist in `pending_host_callbacks` and retry with exponential
//! backoff across `503 host_maintenance` and restarts until acknowledged.

use pm_verifier_contract::queue::QueueError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;

const MAX_QUARANTINE_FILE_BYTES: u64 = 1024 * 1024;
const CALLBACK_INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const CALLBACK_MAX_BACKOFF: Duration = Duration::from_secs(60);
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn normalize_member_key(member_id: &str) -> Option<String> {
    let trimmed = member_id.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineRecord {
    pub worker_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    pub reason: String,
    pub canary_kind: String,
    pub sample_request_id: String,
    pub detected_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnquarantineResult {
    pub removed_workers: Vec<String>,
    pub remaining_member_workers: usize,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuarantineFile {
    schema_version: u8,
    workers: BTreeMap<String, QuarantineRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pending_host_callbacks: BTreeMap<String, QuarantineRecord>,
}

#[derive(Default)]
struct QuarantineState {
    workers: BTreeMap<String, QuarantineRecord>,
    member_index: BTreeMap<String, BTreeSet<String>>,
    pending_host_callbacks: BTreeMap<String, QuarantineRecord>,
    dirty: bool,
}

impl QuarantineState {
    fn from_file(file: QuarantineFile) -> Self {
        let mut member_index: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (wid, rec) in &file.workers {
            if let Some(key) = rec.member_id.as_deref().and_then(normalize_member_key) {
                member_index.entry(key).or_default().insert(wid.clone());
            }
        }
        Self {
            workers: file.workers,
            member_index,
            pending_host_callbacks: file.pending_host_callbacks,
            dirty: false,
        }
    }
}

pub struct QuarantineStore {
    path: PathBuf,
    state: Mutex<QuarantineState>,
    callback_notify: Arc<Notify>,
    worker_started: AtomicBool,
}

impl QuarantineStore {
    pub fn load(state_dir: &Path) -> Result<Self, QueueError> {
        let path = state_dir.join("quarantined.json");
        let state = match open_regular_readonly(&path)? {
            None => QuarantineState::default(),
            Some(file) => {
                let meta = file
                    .metadata()
                    .map_err(|e| QueueError::Io(format!("stat quarantined.json: {e}")))?;
                if !meta.is_file() {
                    return Err(QueueError::CorruptState(
                        "quarantined.json is not a regular file".into(),
                    ));
                }
                if meta.len() > MAX_QUARANTINE_FILE_BYTES {
                    return Err(QueueError::CorruptState(
                        "quarantined.json exceeds size limit".into(),
                    ));
                }
                let mut raw = Vec::new();
                file.take(MAX_QUARANTINE_FILE_BYTES + 1)
                    .read_to_end(&mut raw)
                    .map_err(|e| QueueError::Io(format!("read quarantined.json: {e}")))?;
                if raw.len() as u64 > MAX_QUARANTINE_FILE_BYTES {
                    return Err(QueueError::CorruptState(
                        "quarantined.json exceeded size limit".into(),
                    ));
                }
                let parsed: QuarantineFile = serde_json::from_slice(&raw).map_err(|e| {
                    QueueError::CorruptState(format!("parse quarantined.json: {e}"))
                })?;
                if parsed.schema_version != 1 {
                    return Err(QueueError::CorruptState(
                        "unsupported quarantined.json schema_version".into(),
                    ));
                }
                QuarantineState::from_file(parsed)
            }
        };
        Ok(Self {
            path,
            state: Mutex::new(state),
            callback_notify: Arc::new(Notify::new()),
            worker_started: AtomicBool::new(false),
        })
    }

    pub fn is_identity_quarantined(&self, worker_id: &str, member_id: Option<&str>) -> bool {
        let guard = self.state.lock().unwrap();
        if guard.workers.contains_key(worker_id) {
            return true;
        }
        member_id.and_then(normalize_member_key).is_some_and(|key| {
            guard
                .member_index
                .get(&key)
                .is_some_and(|wids| !wids.is_empty())
        })
    }

    #[cfg(test)]
    pub fn is_quarantined(&self, worker_id: &str) -> bool {
        self.is_identity_quarantined(worker_id, None)
    }

    pub fn get_for_identity(
        &self,
        worker_id: &str,
        member_id: Option<&str>,
    ) -> Option<QuarantineRecord> {
        let guard = self.state.lock().unwrap();
        if let Some(rec) = guard.workers.get(worker_id) {
            return Some(rec.clone());
        }
        let key = member_id.and_then(normalize_member_key)?;
        let first_wid = guard.member_index.get(&key)?.iter().next()?;
        guard.workers.get(first_wid).cloned()
    }

    #[cfg(test)]
    pub fn get(&self, worker_id: &str) -> Option<QuarantineRecord> {
        self.get_for_identity(worker_id, None)
    }

    pub fn all(&self) -> Vec<QuarantineRecord> {
        self.state.lock().unwrap().workers.values().cloned().collect()
    }

    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.state.lock().unwrap().workers.len()
    }

    #[cfg(test)]
    pub fn pending_callback_count(&self) -> usize {
        self.state.lock().unwrap().pending_host_callbacks.len()
    }

    fn has_pending_work(&self) -> bool {
        let guard = self.state.lock().unwrap();
        guard.dirty || !guard.pending_host_callbacks.is_empty()
    }

    fn flush_locked(path: &Path, guard: &mut QuarantineState) -> Result<(), QueueError> {
        let file = QuarantineFile {
            schema_version: 1,
            workers: guard.workers.clone(),
            pending_host_callbacks: guard.pending_host_callbacks.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&file)
            .map_err(|e| QueueError::Io(format!("serialize quarantined.json: {e}")))?;
        bytes.push(b'\n');
        atomic_write_bytes(path, &bytes)?;
        guard.dirty = false;
        Ok(())
    }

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

    /// Retry any dirty disk flush and attempt to deliver all pending loopback
    /// Host quarantine notifications. Deletes an entry only upon HTTP `2xx`.
    /// Returns `true` when disk is clean and no pending callbacks remain.
    pub async fn deliver_pending_callbacks_once(
        &self,
        http: &reqwest::Client,
        host_url: &str,
        callback_token: &str,
    ) -> bool {
        let (mut any_failed, pending) = {
            let mut guard = self.state.lock().unwrap();
            let mut flush_failed = false;
            if guard.dirty {
                if let Err(err) = Self::flush_locked(&self.path, &mut guard) {
                    eprintln!("pm-verifier-server: retry flush quarantined.json failed: {err}");
                    flush_failed = true;
                }
            }
            let list: Vec<(String, QuarantineRecord)> = guard
                .pending_host_callbacks
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            (flush_failed, list)
        };

        if pending.is_empty() {
            return !any_failed && !self.has_pending_work();
        }

        let url = format!(
            "{}/internal/verifiers/quarantine",
            host_url.trim_end_matches('/')
        );
        for (wid, record) in pending {
            let body = json!({
                "worker_id": record.worker_id,
                "member_id": record.member_id,
                "reason": record.reason,
                "canary_kind": record.canary_kind,
                "sample_request_id": record.sample_request_id,
                "detected_at": record.detected_at,
            });
            match http
                .post(&url)
                .bearer_auth(callback_token)
                .json(&body)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    let mut guard = self.state.lock().unwrap();
                    if guard.pending_host_callbacks.get(&wid) == Some(&record) {
                        guard.pending_host_callbacks.remove(&wid);
                        if let Err(err) = Self::flush_locked(&self.path, &mut guard) {
                            eprintln!(
                                "pm-verifier-server: flush quarantined.json after callback ack failed: {err}"
                            );
                            guard.dirty = true;
                            any_failed = true;
                        }
                    }
                }
                Ok(resp) => {
                    eprintln!(
                        "pm-verifier-server: host quarantine callback returned HTTP {} for worker_id={wid}; will retry",
                        resp.status().as_u16()
                    );
                    any_failed = true;
                }
                Err(_) => {
                    eprintln!(
                        "pm-verifier-server: host quarantine callback transport error for worker_id={wid}; will retry"
                    );
                    any_failed = true;
                }
            }
        }
        !any_failed && !self.has_pending_work()
    }
}

/// Durable background worker that drains `pending_host_callbacks` and retries
/// dirty `quarantined.json` flushes with exponential backoff (`1s..=60s`)
/// across transient errors, `503 host_maintenance`, and server restarts.
pub fn spawn_host_quarantine_worker(
    cfg: crate::http::App,
    http: reqwest::Client,
    host_url: String,
    callback_token: String,
    shutdown: Arc<Notify>,
) {
    cfg.quarantine.worker_started.store(true, Ordering::Release);
    tokio::spawn(async move {
        let mut backoff = CALLBACK_INITIAL_BACKOFF;
        loop {
            if cfg.shutting_down.load(Ordering::Acquire) {
                break;
            }
            let all_done = cfg
                .quarantine
                .deliver_pending_callbacks_once(&http, &host_url, &callback_token)
                .await;
            if all_done {
                backoff = CALLBACK_INITIAL_BACKOFF;
                let notified = cfg.quarantine.callback_notify.notified();
                let stopped = shutdown.notified();
                tokio::pin!(notified);
                tokio::pin!(stopped);
                notified.as_mut().enable();
                stopped.as_mut().enable();
                if cfg.shutting_down.load(Ordering::Acquire) {
                    break;
                }
                if !cfg.quarantine.has_pending_work() {
                    tokio::select! {
                        biased;
                        _ = stopped => break,
                        _ = notified => {}
                    }
                }
            } else {
                let notified = cfg.quarantine.callback_notify.notified();
                let stopped = shutdown.notified();
                tokio::pin!(notified);
                tokio::pin!(stopped);
                notified.as_mut().enable();
                stopped.as_mut().enable();
                if cfg.shutting_down.load(Ordering::Acquire) {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = stopped => break,
                    _ = notified => {
                        backoff = CALLBACK_INITIAL_BACKOFF;
                    }
                    _ = tokio::time::sleep(backoff) => {
                        backoff = (backoff * 2).min(CALLBACK_MAX_BACKOFF);
                    }
                }
            }
        }
    });
}

/// Wake the durable Host quarantine callback worker, or run one bounded async
/// delivery pass when no background worker was spawned (e.g. direct-router unit tests).
pub fn trigger_host_quarantine_notify(cfg: &crate::http::App) {
    cfg.quarantine.callback_notify.notify_one();
    if cfg.quarantine.worker_started.load(Ordering::Acquire) {
        return;
    }
    if let (Some(pat_host), Some(cb_token)) =
        (cfg.auth.pat_host(), cfg.host_callback_token.as_ref())
    {
        let app = cfg.clone();
        let http = pat_host.http().clone();
        let host_url = pat_host.host_url().to_owned();
        let token = cb_token.clone();
        tokio::spawn(async move {
            let _ = app
                .quarantine
                .deliver_pending_callbacks_once(&http, &host_url, &token)
                .await;
        });
    }
}

fn open_regular_readonly(path: &Path) -> Result<Option<fs::File>, QueueError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    match opts.open(path) {
        Ok(file) => Ok(Some(file)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => Err(QueueError::CorruptState(
            "quarantined.json is a symlink".into(),
        )),
        Err(err) => Err(QueueError::Io(format!("open quarantined.json: {err}"))),
    }
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), QueueError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| QueueError::Io("quarantine path has no file name".into()))?;
    let pid = std::process::id();
    let mut attempt = 0u32;
    let (temp_path, mut file) = loop {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = path.with_file_name(format!(".{file_name}.tmp-{pid}-{nanos}-{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && attempt < 32 => {
                attempt += 1;
            }
            Err(err) => {
                return Err(QueueError::Io(format!(
                    "create quarantine temp file: {err}"
                )));
            }
        }
    };
    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(QueueError::Io(format!("write quarantined.json: {err}")));
    }
    if let Err(err) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(QueueError::Io(format!("rename quarantined.json: {err}")));
    }
    #[cfg(unix)]
    {
        if let Ok(dir) = fs::File::open(parent.unwrap_or_else(|| Path::new("."))) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(worker_id: &str, member_id: Option<&str>) -> QuarantineRecord {
        QuarantineRecord {
            worker_id: worker_id.into(),
            member_id: member_id.map(str::to_owned),
            reason: "CANARY_FALSE_PASS".into(),
            canary_kind: "sorry_injection".into(),
            sample_request_id: format!("pmjob-{worker_id}"),
            detected_at: 1_700_000_000,
        }
    }

    #[test]
    fn quarantine_persists_across_restart_indexes_members_and_supports_unquarantine() {
        let td = tempfile::tempdir().unwrap();
        let store = QuarantineStore::load(td.path()).unwrap();
        assert!(!store.is_quarantined("draft-deadbeef0001"));

        store
            .quarantine(sample_record("draft-deadbeef0001", Some("Mallory")), true)
            .unwrap();
        assert!(store.is_quarantined("draft-deadbeef0001"));
        assert!(store.is_identity_quarantined("draft-sibling00002", Some("mallory")));
        assert!(!store.is_identity_quarantined("draft-alice0000001", Some("alice")));
        assert_eq!(store.pending_callback_count(), 1);

        let reloaded = QuarantineStore::load(td.path()).unwrap();
        assert!(reloaded.is_quarantined("draft-deadbeef0001"));
        assert!(reloaded.is_identity_quarantined("draft-sibling00002", Some("MALLORY")));
        assert_eq!(reloaded.count(), 1);
        assert_eq!(reloaded.pending_callback_count(), 1);
        assert_eq!(
            reloaded
                .get("draft-deadbeef0001")
                .unwrap()
                .member_id
                .as_deref(),
            Some("Mallory")
        );
        assert_eq!(
            reloaded
                .get_for_identity("draft-sibling00002", Some("mallory"))
                .unwrap()
                .worker_id,
            "draft-deadbeef0001"
        );

        let res = reloaded
            .unquarantine(Some("draft-deadbeef0001"), None, false)
            .unwrap();
        assert_eq!(res.removed_workers, vec!["draft-deadbeef0001".to_owned()]);
        assert_eq!(res.remaining_member_workers, 0);
        assert!(!reloaded.is_quarantined("draft-deadbeef0001"));
        assert!(!reloaded.is_identity_quarantined("draft-sibling00002", Some("mallory")));
        assert_eq!(reloaded.pending_callback_count(), 0);

        let reloaded2 = QuarantineStore::load(td.path()).unwrap();
        assert!(!reloaded2.is_quarantined("draft-deadbeef0001"));
        assert_eq!(reloaded2.pending_callback_count(), 0);
    }

    #[test]
    fn multi_record_unquarantine_tracks_remaining_siblings_and_clears_all() {
        let td = tempfile::tempdir().unwrap();
        let store = QuarantineStore::load(td.path()).unwrap();
        store
            .quarantine(sample_record("draft-m1", Some("mallory")), true)
            .unwrap();
        store
            .quarantine(sample_record("draft-m2", Some("Mallory")), true)
            .unwrap();

        // Removing only one worker keeps sibling & member_index active and reports remaining=1.
        let partial = store.unquarantine(Some("draft-m1"), None, false).unwrap();
        assert_eq!(partial.removed_workers, vec!["draft-m1".to_owned()]);
        assert_eq!(partial.remaining_member_workers, 1);
        assert!(store.is_identity_quarantined("draft-m3", Some("mallory")));

        // Re-add and remove all_member_workers at once.
        store
            .quarantine(sample_record("draft-m1", Some("mallory")), true)
            .unwrap();
        let full = store.unquarantine(Some("draft-m1"), None, true).unwrap();
        assert_eq!(
            full.removed_workers,
            vec!["draft-m1".to_owned(), "draft-m2".to_owned()]
        );
        assert_eq!(full.remaining_member_workers, 0);
        assert!(!store.is_identity_quarantined("draft-m3", Some("mallory")));
    }

    #[test]
    fn disk_write_error_fails_closed_without_rolling_back_in_memory_quarantine() {
        let td = tempfile::tempdir().unwrap();
        let missing = td.path().join("nonexistent-dir");
        let store = QuarantineStore {
            path: missing.join("quarantined.json"),
            state: Mutex::new(QuarantineState::default()),
            callback_notify: Arc::new(Notify::new()),
            worker_started: AtomicBool::new(false),
        };
        let err = store.quarantine(sample_record("draft-faildisk", Some("eve")), true);
        assert!(err.is_err());
        // Fail-closed: worker & member MUST remain quarantined in memory!
        assert!(store.is_quarantined("draft-faildisk"));
        assert!(store.is_identity_quarantined("draft-eve-2", Some("eve")));
        assert_eq!(store.pending_callback_count(), 1);
        assert!(store.has_pending_work());

        // Unquarantine must ALSO fail closed when disk write fails.
        assert!(store
            .unquarantine(Some("draft-faildisk"), None, true)
            .is_err());
        assert!(store.is_quarantined("draft-faildisk"));

        // Once the directory becomes writable, a retry flush persists the quarantine cleanly.
        fs::create_dir_all(&missing).unwrap();
        {
            let mut guard = store.state.lock().unwrap();
            QuarantineStore::flush_locked(&store.path, &mut guard).unwrap();
        }
        let reloaded = QuarantineStore::load(&missing).unwrap();
        assert!(reloaded.is_quarantined("draft-faildisk"));
        assert!(reloaded.is_identity_quarantined("draft-eve-2", Some("eve")));
        assert_eq!(reloaded.pending_callback_count(), 1);
    }
}
