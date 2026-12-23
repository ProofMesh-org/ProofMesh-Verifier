//! Persistent zero-millisecond worker quarantine store (`state_dir/quarantined.json`).
//!
//! When a worker reports `Outcome::Passed` on a provably-failing negative
//! canary, it is quarantined immediately in memory and atomically persisted on
//! disk (0600, symlink-safe) so restarts never re-admit a compromised worker.

use pm_verifier_contract::queue::QueueError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_QUARANTINE_FILE_BYTES: u64 = 1024 * 1024;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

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

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuarantineFile {
    schema_version: u8,
    workers: BTreeMap<String, QuarantineRecord>,
}

pub struct QuarantineStore {
    path: PathBuf,
    records: Mutex<BTreeMap<String, QuarantineRecord>>,
}

impl QuarantineStore {
    pub fn load(state_dir: &Path) -> Result<Self, QueueError> {
        let path = state_dir.join("quarantined.json");
        let records = match open_regular_readonly(&path)? {
            None => BTreeMap::new(),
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
                parsed.workers
            }
        };
        Ok(Self {
            path,
            records: Mutex::new(records),
        })
    }

    pub fn is_quarantined(&self, worker_id: &str) -> bool {
        self.records.lock().unwrap().contains_key(worker_id)
    }

    pub fn get(&self, worker_id: &str) -> Option<QuarantineRecord> {
        self.records.lock().unwrap().get(worker_id).cloned()
    }

    pub fn all(&self) -> Vec<QuarantineRecord> {
        self.records.lock().unwrap().values().cloned().collect()
    }

    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.records.lock().unwrap().len()
    }

    pub fn quarantine(&self, record: QuarantineRecord) -> Result<(), QueueError> {
        let mut guard = self.records.lock().unwrap();
        let worker_id = record.worker_id.clone();
        let prev = guard.insert(worker_id.clone(), record);
        let file = QuarantineFile {
            schema_version: 1,
            workers: guard.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&file)
            .map_err(|e| QueueError::Io(format!("serialize quarantined.json: {e}")))?;
        bytes.push(b'\n');
        if let Err(err) = atomic_write_bytes(&self.path, &bytes) {
            if let Some(old) = prev {
                guard.insert(worker_id, old);
            } else {
                guard.remove(&worker_id);
            }
            return Err(err);
        }
        Ok(())
    }

    pub fn unquarantine(&self, worker_id: &str) -> Result<bool, QueueError> {
        let mut guard = self.records.lock().unwrap();
        let Some(removed) = guard.remove(worker_id) else {
            return Ok(false);
        };
        let file = QuarantineFile {
            schema_version: 1,
            workers: guard.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&file)
            .map_err(|e| QueueError::Io(format!("serialize quarantined.json: {e}")))?;
        bytes.push(b'\n');
        if let Err(err) = atomic_write_bytes(&self.path, &bytes) {
            guard.insert(worker_id.to_owned(), removed);
            return Err(err);
        }
        Ok(true)
    }
}

/// Best-effort loopback notification to `pm-host` so the offending PAT's
/// `trusted_verifier` role can be revoked immediately in PostgreSQL.
pub fn spawn_host_quarantine_notify(
    http: reqwest::Client,
    host_url: String,
    callback_token: String,
    record: QuarantineRecord,
) {
    tokio::spawn(async move {
        let url = format!(
            "{}/internal/verifiers/quarantine",
            host_url.trim_end_matches('/')
        );
        let body = json!({
            "worker_id": record.worker_id,
            "member_id": record.member_id,
            "reason": record.reason,
            "canary_kind": record.canary_kind,
            "sample_request_id": record.sample_request_id,
            "detected_at": record.detected_at,
        });
        for attempt in 0..2 {
            match http
                .post(&url)
                .bearer_auth(&callback_token)
                .json(&body)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => return,
                Ok(resp) => {
                    eprintln!(
                        "pm-verifier-server: host quarantine callback returned HTTP {} (attempt {})",
                        resp.status().as_u16(),
                        attempt + 1
                    );
                }
                Err(_) => {
                    eprintln!(
                        "pm-verifier-server: host quarantine callback transport error (attempt {})",
                        attempt + 1
                    );
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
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

    #[test]
    fn quarantine_persists_across_restart_and_supports_unquarantine() {
        let td = tempfile::tempdir().unwrap();
        let store = QuarantineStore::load(td.path()).unwrap();
        assert!(!store.is_quarantined("draft-deadbeef0001"));

        store
            .quarantine(QuarantineRecord {
                worker_id: "draft-deadbeef0001".into(),
                member_id: Some("mallory".into()),
                reason: "CANARY_FALSE_PASS".into(),
                canary_kind: "sorry_injection".into(),
                sample_request_id: "pmjob-0001".into(),
                detected_at: 1_700_000_000,
            })
            .unwrap();
        assert!(store.is_quarantined("draft-deadbeef0001"));

        let reloaded = QuarantineStore::load(td.path()).unwrap();
        assert!(reloaded.is_quarantined("draft-deadbeef0001"));
        assert_eq!(reloaded.count(), 1);
        assert_eq!(
            reloaded
                .get("draft-deadbeef0001")
                .unwrap()
                .member_id
                .as_deref(),
            Some("mallory")
        );

        assert!(reloaded.unquarantine("draft-deadbeef0001").unwrap());
        assert!(!reloaded.is_quarantined("draft-deadbeef0001"));

        let reloaded2 = QuarantineStore::load(td.path()).unwrap();
        assert!(!reloaded2.is_quarantined("draft-deadbeef0001"));
    }
}
