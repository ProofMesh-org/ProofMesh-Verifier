use super::{
    LeanPayload, PayloadStore, RunnerPayload, RunnerPayloadStore, MAX_LEAN_PAYLOAD_BYTES,
    MAX_RUNNER_PAYLOAD_BYTES,
};
use pm_verifier_contract::{
    fs_util::atomic_write_bytes, protocol::Request, queue::QueueError, runner::ParsedRunnerJob,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

const MAX_RUNNER_PAYLOAD_STORAGE_BYTES: usize = MAX_RUNNER_PAYLOAD_BYTES + 65_536;

impl RunnerPayloadStore {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            dir: state_dir.join("runner_payloads"),
        }
    }

    pub(super) fn payload_path(&self, request_id: &str) -> PathBuf {
        self.dir.join(format!(
            "{}.json",
            hex::encode(Sha256::digest(request_id.as_bytes()))
        ))
    }

    pub fn store(&self, payload: &RunnerPayload) -> Result<(), QueueError> {
        let mut bytes = serde_json::to_vec(payload)
            .map_err(|e| QueueError::Io(format!("serialize runner payload: {e}")))?;
        bytes.push(b'\n');
        if bytes.len() > MAX_RUNNER_PAYLOAD_STORAGE_BYTES {
            return Err(QueueError::Protocol(
                "serialized runner payload exceeds limit".into(),
            ));
        }
        atomic_write_bytes(&self.payload_path(&payload.request.request_id), &bytes)
            .map_err(|e| QueueError::Io(format!("write runner payload: {e}")))
    }

    pub fn load(&self, expected: &Request) -> Result<Option<RunnerPayload>, QueueError> {
        Ok(self.load_validated(expected)?.map(|(payload, _)| payload))
    }

    pub fn load_validated(
        &self,
        expected: &Request,
    ) -> Result<Option<(RunnerPayload, ParsedRunnerJob)>, QueueError> {
        let path = self.payload_path(&expected.request_id);
        let Some(file) = open_sidecar_file(&path)? else {
            return Ok(None);
        };
        let meta = file
            .metadata()
            .map_err(|e| QueueError::Io(format!("stat runner payload: {e}")))?;
        if !meta.is_file() {
            return Err(QueueError::CorruptState(
                "runner payload entry is not a regular file".into(),
            ));
        }
        if meta.len() > MAX_RUNNER_PAYLOAD_STORAGE_BYTES as u64 {
            return Err(QueueError::CorruptState(
                "runner payload exceeds size limit".into(),
            ));
        }
        let mut raw = Vec::new();
        file.take(MAX_RUNNER_PAYLOAD_STORAGE_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|e| QueueError::Io(format!("read runner payload: {e}")))?;
        if raw.len() > MAX_RUNNER_PAYLOAD_STORAGE_BYTES {
            return Err(QueueError::CorruptState(
                "runner payload exceeded size limit while reading".into(),
            ));
        }
        let payload: RunnerPayload = serde_json::from_slice(&raw)
            .map_err(|e| QueueError::CorruptState(format!("parse runner payload: {e}")))?;
        if payload.request != *expected {
            return Err(QueueError::CorruptState(
                "runner payload diverges from queue request".into(),
            ));
        }
        let limits = payload
            .validate()
            .map_err(|e| QueueError::CorruptState(e.into()))?;
        Ok(Some((payload, limits)))
    }

    pub fn remove(&self, request_id: &str) {
        let _ = fs::remove_file(self.payload_path(request_id));
    }

    /// Sweep orphan regular `*.json` runner payload sidecars not present in
    /// `live_request_ids` and stale `.tmp-*` files older than 5 minutes.
    /// Must be invoked while `queue.json.lock` is held.
    pub fn gc_orphans(&self, live_request_ids: &BTreeSet<String>) -> usize {
        gc_orphan_sidecars(&self.dir, live_request_ids)
    }
}

impl PayloadStore {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            dir: state_dir.join("lean_payloads"),
        }
    }

    pub(super) fn payload_path(&self, request_id: &str) -> PathBuf {
        self.dir.join(format!(
            "{}.json",
            hex::encode(Sha256::digest(request_id.as_bytes()))
        ))
    }

    pub fn store(&self, payload: &LeanPayload) -> Result<(), QueueError> {
        if payload.resource_hint.is_some() {
            return Err(QueueError::Protocol(
                "resource hints are memory-only".into(),
            ));
        }
        let mut bytes = serde_json::to_vec(payload)
            .map_err(|e| QueueError::Io(format!("serialize lean payload: {e}")))?;
        bytes.push(b'\n');
        if bytes.len() > MAX_LEAN_PAYLOAD_BYTES {
            return Err(QueueError::Protocol(
                "serialized lean payload exceeds limit".into(),
            ));
        }
        atomic_write_bytes(&self.payload_path(&payload.request.request_id), &bytes)
            .map_err(|e| QueueError::Io(format!("write lean payload: {e}")))
    }

    /// Check the sidecar against the durable scheduling record. Missing
    /// sidecars are accepted only for legacy requests without requirements.
    pub fn load_for_job(
        &self,
        job: &pm_verifier_contract::queue::JobRecord,
    ) -> Result<Option<LeanPayload>, QueueError> {
        let payload = self.load(&job.request)?;
        if payload
            .as_ref()
            .map(|p| &p.required_modules)
            .is_some_and(|m| m != &job.required_modules)
            || (payload.is_none() && !job.required_modules.is_empty())
        {
            return Err(QueueError::CorruptState(
                "missing or mismatched required_modules sidecar".into(),
            ));
        }
        Ok(payload)
    }

    pub fn load(&self, expected: &Request) -> Result<Option<LeanPayload>, QueueError> {
        let path = self.payload_path(&expected.request_id);
        let Some(file) = open_sidecar_file(&path)? else {
            return Ok(None);
        };
        let meta = file
            .metadata()
            .map_err(|e| QueueError::Io(format!("stat lean payload: {e}")))?;
        if !meta.is_file() {
            return Err(QueueError::CorruptState(
                "lean payload entry is not a regular file".into(),
            ));
        }
        if meta.len() > MAX_LEAN_PAYLOAD_BYTES as u64 {
            return Err(QueueError::CorruptState(
                "lean payload exceeds size limit".into(),
            ));
        }
        let mut raw = Vec::new();
        file.take(MAX_LEAN_PAYLOAD_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|e| QueueError::Io(format!("read lean payload: {e}")))?;
        if raw.len() > MAX_LEAN_PAYLOAD_BYTES {
            return Err(QueueError::CorruptState(
                "lean payload exceeded size limit while reading".into(),
            ));
        }
        let payload: LeanPayload = serde_json::from_slice(&raw)
            .map_err(|e| QueueError::CorruptState(format!("parse lean payload: {e}")))?;
        if payload.request != *expected || payload.validate().is_err() {
            return Err(QueueError::CorruptState(
                "lean payload diverges from queue request".into(),
            ));
        }
        Ok(Some(payload))
    }

    pub fn remove(&self, request_id: &str) {
        let _ = fs::remove_file(self.payload_path(request_id));
    }

    /// Sweep orphan regular `*.json` payload sidecars not present in
    /// `live_request_ids` and stale `.tmp-*` files older than 5 minutes.
    /// Must be invoked while `queue.json.lock` is held.
    pub fn gc_orphans(&self, live_request_ids: &BTreeSet<String>) -> usize {
        gc_orphan_sidecars(&self.dir, live_request_ids)
    }
}

fn gc_orphan_sidecars(dir: &Path, live_request_ids: &BTreeSet<String>) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let live_names: BTreeSet<String> = live_request_ids
        .iter()
        .map(|id| format!("{}.json", hex::encode(Sha256::digest(id.as_bytes()))))
        .collect();
    let now_sys = SystemTime::now();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let should_remove = if name.ends_with(".json") && !name.starts_with('.') {
            !live_names.contains(&name)
        } else if name.starts_with('.') && name.contains(".tmp-") {
            meta.modified()
                .ok()
                .and_then(|m| now_sys.duration_since(m).ok())
                .is_some_and(|age| age >= Duration::from_secs(300))
        } else {
            false
        };
        if should_remove && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn open_sidecar_file(path: &Path) -> Result<Option<fs::File>, QueueError> {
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
            "lean payload entry is a symlink".into(),
        )),
        Err(err) => Err(QueueError::Io(format!("open lean payload: {err}"))),
    }
}
