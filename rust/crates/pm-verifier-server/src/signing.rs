//! Persistent once-on-completion HMAC-SHA256 receipt signing with key-ID metadata.
//!
//! Wire format remains 100% compatible with `ProofMesh` `verifier-shadow`:
//! `HMAC-SHA256(key, "pm-verifier-v1\n" || payload)` hex-encoded in `signed.mac`.
use hmac::{Hmac, Mac};
use pm_verifier_contract::{
    protocol::{is_valid_identifier, is_valid_sha256_hex, Receipt},
    queue::QueueError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const SIGNING_DOMAIN: &[u8] = b"pm-verifier-v1\n";
const MAX_SIGNED_RECEIPT_BYTES: u64 = 65_536;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReceipt {
    pub payload: String,
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

pub struct ReceiptSigner {
    dir: PathBuf,
    key: Vec<u8>,
    kid: Option<String>,
}

impl ReceiptSigner {
    pub fn new(state_dir: &Path, key: Vec<u8>, kid: Option<String>) -> Result<Self, &'static str> {
        Hmac::<Sha256>::new_from_slice(&key).map_err(|_| "invalid receipt HMAC key")?;
        if !kid.as_deref().is_none_or(is_valid_identifier) {
            return Err("invalid PM_VERIFY_RECEIPT_KEY_ID");
        }
        Ok(Self {
            dir: state_dir.join("signed_receipts"),
            key,
            kid,
        })
    }

    fn receipt_path(&self, request_id: &str) -> PathBuf {
        self.dir.join(format!(
            "{}.json",
            hex::encode(Sha256::digest(request_id.as_bytes()))
        ))
    }

    pub fn sign(&self, receipt: &Receipt) -> Result<SignedReceipt, QueueError> {
        let canonical = serde_json::to_value(receipt)
            .map_err(|e| QueueError::Io(format!("canonicalize receipt: {e}")))?;
        let payload = serde_json::to_string(&canonical)
            .map_err(|e| QueueError::Io(format!("serialize receipt: {e}")))?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key)
            .map_err(|_| QueueError::Io("invalid HMAC key".into()))?;
        mac.update(SIGNING_DOMAIN);
        mac.update(payload.as_bytes());
        Ok(SignedReceipt {
            payload,
            mac: hex::encode(mac.finalize().into_bytes()),
            kid: self.kid.clone(),
        })
    }

    pub fn store_overwrite(
        &self,
        request_id: &str,
        signed: &SignedReceipt,
    ) -> Result<(), QueueError> {
        let mut bytes = serde_json::to_vec(signed)
            .map_err(|e| QueueError::Io(format!("serialize signed receipt: {e}")))?;
        bytes.push(b'\n');
        atomic_write_bytes(&self.receipt_path(request_id), &bytes)
    }

    pub fn remove(&self, request_id: &str) {
        let _ = fs::remove_file(self.receipt_path(request_id));
    }

    /// Sweep orphan regular `*.json` signed receipt sidecars not present in
    /// `live_request_ids` and stale `.tmp-*` files older than 5 minutes.
    /// Must be invoked while `queue.json.lock` is held.
    pub fn gc_orphans(&self, live_request_ids: &BTreeSet<String>) -> usize {
        let Ok(entries) = fs::read_dir(&self.dir) else {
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

    pub fn load(
        &self,
        request_id: &str,
        expected: &Receipt,
    ) -> Result<Option<SignedReceipt>, QueueError> {
        let path = self.receipt_path(request_id);
        let Some(file) = open_sidecar_file(&path)? else {
            return Ok(None);
        };
        let meta = file
            .metadata()
            .map_err(|e| QueueError::Io(format!("stat signed receipt: {e}")))?;
        if !meta.is_file() {
            return Err(QueueError::CorruptState(
                "signed receipt entry is not a regular file".into(),
            ));
        }
        if meta.len() > MAX_SIGNED_RECEIPT_BYTES {
            return Err(QueueError::CorruptState(
                "signed receipt exceeds size limit".into(),
            ));
        }
        let mut raw = Vec::new();
        file.take(MAX_SIGNED_RECEIPT_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| QueueError::Io(format!("read signed receipt: {e}")))?;
        if raw.len() as u64 > MAX_SIGNED_RECEIPT_BYTES {
            return Err(QueueError::CorruptState(
                "signed receipt exceeded size limit while reading".into(),
            ));
        }
        let signed: SignedReceipt = serde_json::from_slice(&raw)
            .map_err(|e| QueueError::CorruptState(format!("parse signed receipt: {e}")))?;
        if !is_valid_sha256_hex(&signed.mac) {
            return Err(QueueError::CorruptState(
                "signed receipt has invalid mac digest".into(),
            ));
        }
        if !signed.kid.as_deref().is_none_or(is_valid_identifier) {
            return Err(QueueError::CorruptState(
                "signed receipt has invalid kid".into(),
            ));
        }
        let parsed: Receipt = serde_json::from_str(&signed.payload)
            .map_err(|e| QueueError::CorruptState(format!("parse signed receipt payload: {e}")))?;
        if &parsed != expected {
            return Err(QueueError::CorruptState(
                "signed receipt payload diverges from queue receipt".into(),
            ));
        }
        Ok(Some(signed))
    }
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
            "signed receipt entry is a symlink".into(),
        )),
        Err(err) => Err(QueueError::Io(format!("open signed receipt: {err}"))),
    }
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), QueueError> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(dir)
            .map_err(|e| QueueError::Io(format!("create signed_receipts dir: {e}")))?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| QueueError::Io("signed receipt path has no file name".into()))?;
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
                    "create signed receipt temp file: {err}"
                )));
            }
        }
    };

    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(QueueError::Io(format!("write/sync signed receipt: {err}")));
    }
    if let Err(err) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(QueueError::Io(format!("rename signed receipt: {err}")));
    }
    #[cfg(unix)]
    {
        if let Ok(dir) = fs::File::open(parent.unwrap_or_else(|| Path::new("."))) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use pm_verifier_contract::protocol::{ExecutionLease, Outcome, Request};
    use std::os::unix::fs::{symlink, MetadataExt};

    #[test]
    fn sidecar_permissions_and_symlink_rejection() {
        let td = tempfile::tempdir().unwrap();
        let signer = ReceiptSigner::new(
            td.path(),
            b"receipt-key-0123456789abcdef01234567".to_vec(),
            Some("k1".into()),
        )
        .unwrap();
        let req = Request {
            schema_version: 1,
            request_id: "perm-job".into(),
            project_id: "alpha".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "0.1.0".into(),
            work_id: "w-1".into(),
            work_version: 1,
            delivery_id: "d-1".into(),
            capability: "lean4:l1".into(),
            environment_id: "lean436".into(),
            content_sha256: "a".repeat(64),
        };
        let lease = ExecutionLease {
            lease_id: "lease-0000000000000001".into(),
            request_id: req.request_id.clone(),
            worker_id: "worker-1".into(),
            epoch: 1,
            attempt: 1,
            acquired_at: 100,
            expires_at: 220,
        };
        let r = Receipt::from_request_and_lease(&req, &lease, Outcome::Passed, None, true, None);
        let signed = signer.sign(&r).unwrap();
        signer.store_overwrite(&req.request_id, &signed).unwrap();

        let dir_mode = fs::metadata(&signer.dir).unwrap().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let path = signer.receipt_path(&req.request_id);
        let file_mode = fs::metadata(&path).unwrap().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
        let loaded = signer.load(&req.request_id, &r).unwrap();
        assert_eq!(loaded, Some(signed.clone()));

        let target = td.path().join("target.json");
        fs::write(&target, b"{}").unwrap();
        fs::remove_file(&path).unwrap();
        symlink(&target, &path).unwrap();
        assert!(matches!(
            signer.load(&req.request_id, &r),
            Err(QueueError::CorruptState(_))
        ));

        // Verify gc_orphans deletes unreferenced receipt files while preserving live ones.
        fs::remove_file(&path).unwrap();
        signer.store_overwrite("live-rec", &signed).unwrap();
        signer.store_overwrite("orphan-rec", &signed).unwrap();
        let live_ids = BTreeSet::from(["live-rec".to_owned()]);
        assert_eq!(signer.gc_orphans(&live_ids), 1);
        assert!(signer.receipt_path("live-rec").is_file());
        assert!(!signer.receipt_path("orphan-rec").exists());
    }
}
