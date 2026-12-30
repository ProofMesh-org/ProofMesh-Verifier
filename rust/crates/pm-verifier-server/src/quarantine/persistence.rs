use super::{normalize_member_key, QuarantineRecord, QuarantineState, QuarantineStore};
use pm_verifier_contract::{fs_util::atomic_write_bytes, queue::QueueError};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{self, Read},
    path::Path,
    sync::{atomic::AtomicBool, Arc, Mutex},
};
use tokio::sync::Notify;

const MAX_QUARANTINE_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuarantineFile {
    schema_version: u8,
    workers: BTreeMap<String, QuarantineRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pending_host_callbacks: BTreeMap<String, QuarantineRecord>,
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

    pub(super) fn flush_locked(path: &Path, guard: &mut QuarantineState) -> Result<(), QueueError> {
        let file = QuarantineFile {
            schema_version: 1,
            workers: guard.workers.clone(),
            pending_host_callbacks: guard.pending_host_callbacks.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&file)
            .map_err(|e| QueueError::Io(format!("serialize quarantined.json: {e}")))?;
        bytes.push(b'\n');
        atomic_write_bytes(path, &bytes)
            .map_err(|e| QueueError::Io(format!("write quarantined.json: {e}")))?;
        guard.dirty = false;
        Ok(())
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
