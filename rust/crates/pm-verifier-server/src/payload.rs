//! Hardened sidecar storage for data-only Lean payloads (`POST /v1/enqueue-lean`,
//! `POST /v1/payload`). Only source, frozen declarations, and import allowlists
//! cross the network; executable and workspace paths stay pinned on the worker.
use pm_verifier_contract::{
    fs_util::atomic_write_bytes,
    lean::{valid_module_name, valid_signature_sizes, LeanLane},
    protocol::{is_valid_sha256_hex, Request},
    queue::QueueError,
    runner::ParsedRunnerJob,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

pub const MAX_LEAN_PAYLOAD_BYTES: usize = 2_621_440;
pub const MAX_RUNNER_PAYLOAD_BYTES: usize = 1_048_576;
const MAX_RUNNER_PAYLOAD_STORAGE_BYTES: usize = MAX_RUNNER_PAYLOAD_BYTES + 65_536;
const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;
const MAX_ALLOWED_IMPORTS: usize = 256;

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeanPayload {
    pub request: Request,
    pub source: String,
    pub signatures: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_imports: Option<BTreeSet<String>>,
    /// Exact modules the trusted L1 executor must have installed.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_modules: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_module: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_sorry: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitter_member_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::scheduler::deserialize_vector",
        skip_serializing_if = "Option::is_none"
    )]
    pub resource_hint: Option<crate::scheduler::JobTresDemand>,
}

impl LeanPayload {
    pub fn requires_mathlib(&self) -> bool {
        self.allowed_imports.as_ref().is_none_or(|imports| {
            pm_verifier_contract::protocol::needs_mathlib_in_source(&self.source, imports, true)
        }) || (LeanLane::from_scope(&self.request.capability, &self.request.environment_id)
            == Some(LeanLane::Closure)
            && pm_verifier_contract::protocol::closure_needs_mathlib(&self.source))
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        self.request.validate().map_err(|_| "invalid request")?;
        let lane = LeanLane::from_scope(&self.request.capability, &self.request.environment_id)
            .ok_or("unsupported capability for lean payload")?;
        if self.allow_sorry && !lane.is_draft() {
            return Err("allow_sorry is only permitted for lean4:l1-draft");
        }
        if self.resource_hint.is_some_and(|hint| !hint.is_valid()) {
            return Err("invalid resource_hint");
        }
        if let Some(member) = &self.submitter_member_id {
            let trimmed = member.trim();
            if trimmed.is_empty()
                || trimmed.len() > 64
                || trimmed != member
                || !member.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err("invalid submitter_member_id");
            }
        }
        if self.source.is_empty()
            || self.source.len() > MAX_SOURCE_BYTES
            || self.source.as_bytes().contains(&0)
        {
            return Err("invalid lean source");
        }
        let digest = hex::encode(Sha256::digest(self.source.as_bytes()));
        if !is_valid_sha256_hex(&digest) || digest != self.request.content_sha256 {
            return Err("source sha256 mismatch");
        }
        let standalone_l1 =
            matches!(lane, LeanLane::L1 | LeanLane::L1Glue) && self.target_module.is_none();
        if !lane.valid_target(self.target_module.as_deref(), &self.signatures)
            || !valid_signature_sizes(&self.signatures, standalone_l1)
            || self
                .signatures
                .iter()
                .any(|sig| sig.trim().is_empty() || sig.as_bytes().contains(&0))
        {
            return Err("invalid signatures");
        }
        if self.allowed_imports.as_ref().is_some_and(|imports| {
            imports.len() > MAX_ALLOWED_IMPORTS
                || !imports.iter().all(|m| valid_module_name(m))
                || (lane.is_build() && !imports.is_empty())
        }) {
            return Err("invalid allowed_imports");
        }
        if lane == LeanLane::Closure && self.allowed_imports.is_none() {
            return Err("closure requires explicit allowed_imports");
        }
        if (!self.required_modules.is_empty() && self.request.capability != "lean4:l1")
            || !pm_verifier_contract::lean::valid_required_modules(&self.required_modules)
            || (!self.required_modules.is_empty()
                && self
                    .allowed_imports
                    .as_ref()
                    .is_none_or(|imports| !self.required_modules.is_subset(imports)))
        {
            return Err("invalid required_modules");
        }
        Ok(())
    }

    /// Strips host-only scheduling metadata before
    /// sending the data-only payload across the worker boundary.
    pub fn for_worker(&self) -> Self {
        let mut out = self.clone();
        out.submitter_member_id = None;
        out.resource_hint = None;
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerPayload {
    pub request: Request,
    pub job_json: String,
}

impl RunnerPayload {
    pub fn validate(&self) -> Result<ParsedRunnerJob, &'static str> {
        self.request.validate().map_err(|_| "invalid request")?;
        if self.request.capability.starts_with("lean4:") {
            return Err("lean4 capability not allowed for runner payload");
        }
        if self.job_json.is_empty()
            || self.job_json.len() > MAX_RUNNER_PAYLOAD_BYTES
            || self.job_json.as_bytes().contains(&0)
        {
            return Err("invalid runner job_json");
        }
        let digest = hex::encode(Sha256::digest(self.job_json.as_bytes()));
        if !is_valid_sha256_hex(&digest) || digest != self.request.content_sha256 {
            return Err("job_json sha256 mismatch");
        }
        pm_verifier_contract::runner::validate_runner_job_json(&self.job_json, Some(&self.request))
    }
}

pub struct RunnerPayloadStore {
    dir: PathBuf,
}

impl RunnerPayloadStore {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            dir: state_dir.join("runner_payloads"),
        }
    }

    fn payload_path(&self, request_id: &str) -> PathBuf {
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

pub struct PayloadStore {
    dir: PathBuf,
}

impl PayloadStore {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            dir: state_dir.join("lean_payloads"),
        }
    }

    fn payload_path(&self, request_id: &str) -> PathBuf {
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt};

    fn sample_payload(request_id: &str, source: &str) -> LeanPayload {
        LeanPayload {
            request: Request {
                schema_version: 1,
                request_id: request_id.into(),
                project_id: "alpha".into(),
                bench_id: "lean4-proof".into(),
                manifest_version: "1".into(),
                work_id: "w-1".into(),
                work_version: 1,
                delivery_id: "d-1".into(),
                capability: "lean4:l1".into(),
                environment_id: "lean436".into(),
                content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
            },
            source: source.into(),
            signatures: vec!["theorem goal : True".into()],
            allowed_imports: Some(BTreeSet::from(["Init".into(), "Mathlib".into()])),
            required_modules: Default::default(),
            target_module: None,
            allow_sorry: false,
            resource_hint: None,
            submitter_member_id: None,
        }
    }

    #[test]
    fn large_standalone_l1_glue_round_trips_without_truncation() {
        let td = tempfile::tempdir().unwrap();
        let store = PayloadStore::new(td.path());
        let signature = format!("theorem goal (child : True){}: True", " ".repeat(33_000));
        let source = format!("{signature} := by exact child\n");
        let mut payload = sample_payload("large-glue", &source);
        payload.signatures = vec![signature];
        payload.validate().unwrap();
        store.store(&payload).unwrap();
        assert_eq!(store.load(&payload.request).unwrap().unwrap(), payload);

        payload.request.capability = "lean4:l1-glue".into();
        payload.validate().unwrap();
        payload.request.capability = "lean4:l1-draft".into();
        assert_eq!(payload.validate(), Err("invalid signatures"));
        payload.allow_sorry = true;
        assert_eq!(payload.validate(), Err("invalid signatures"));
        payload.allow_sorry = false;
        payload.request.capability = "lean4:l1".into();
        payload.target_module = Some("Demo".into());
        assert_eq!(payload.validate(), Err("invalid signatures"));
        payload.target_module = None;
        payload.signatures.push("theorem other : True".into());
        assert_eq!(payload.validate(), Err("invalid signatures"));
    }

    #[test]
    fn sidecar_permissions_symlink_rejection_and_cleanup() {
        let td = tempfile::tempdir().unwrap();
        let store = PayloadStore::new(td.path());
        let payload = sample_payload("payload-job-1", "theorem goal : True := by trivial\n");
        payload.validate().unwrap();
        store.store(&payload).unwrap();

        let dir_mode = fs::metadata(&store.dir).unwrap().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let path = store.payload_path(&payload.request.request_id);
        let file_mode = fs::metadata(&path).unwrap().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
        assert_eq!(store.load(&payload.request).unwrap(), Some(payload.clone()));

        let target = td.path().join("target.json");
        fs::write(&target, b"{}").unwrap();
        fs::remove_file(&path).unwrap();
        symlink(&target, &path).unwrap();
        assert!(matches!(
            store.load(&payload.request),
            Err(QueueError::CorruptState(_))
        ));

        store.remove(&payload.request.request_id);
        assert_eq!(store.load(&payload.request).unwrap(), None);
    }

    #[test]
    fn rejects_hash_mismatch_and_unknown_executable_fields() {
        let mut bad = sample_payload("bad-hash", "theorem goal : True := by trivial\n");
        bad.source = "theorem goal : True := by decide\n".into();
        assert!(bad.validate().is_err());

        let with_lean_path = serde_json::json!({
            "request": bad.request,
            "source": "theorem goal : True := by trivial\n",
            "signatures": ["theorem goal : True"],
            "lean": "/bin/sh"
        });
        assert!(serde_json::from_value::<LeanPayload>(with_lean_path).is_err());
    }

    #[test]
    fn closure_payload_requires_its_dedicated_shape_and_disallows_drafts() {
        let source = r#"{"policy":"closure-v1"}"#;
        let mut payload = sample_payload("closure-job", source);
        payload.request.capability = "lean4:closure-v1".into();
        payload.signatures = vec!["theorem exported : True".into()];
        payload.allowed_imports = Some(BTreeSet::new());
        payload.validate().unwrap();
        payload.source = r#"{"policy":"closure-v1","modules":[{"source":"import Mathlib.Data.Nat.Basic\ntheorem x : True := by trivial"}],"consumer":"import PmClosureA"}"#.into();
        assert!(payload.requires_mathlib());
        payload.source = payload
            .source
            .replace("import Mathlib", "/- note -/ import Mathlib");
        assert!(payload.requires_mathlib());
        payload.source = payload.source.replace("Mathlib.Data.Nat.Basic", "Init");
        assert!(!payload.requires_mathlib());
        payload.source = source.into();
        payload.allowed_imports = None;
        assert!(payload.validate().is_err());
        payload.allowed_imports = Some(BTreeSet::new());

        payload.allow_sorry = true;
        assert!(payload.validate().is_err());
        payload.allow_sorry = false;
        payload.target_module = Some("PmClosure.Consumer".into());
        assert!(payload.validate().is_err());
        payload.target_module = None;
        payload.signatures.clear();
        assert!(payload.validate().is_err());
    }

    #[test]
    fn requires_mathlib_inspects_comment_masked_source_and_missing_allowlist() {
        let mut init_only =
            sample_payload("init-1", "import Init\ntheorem goal : True := by trivial\n");
        init_only.allowed_imports = Some(BTreeSet::from(["Init".into()]));
        assert!(!init_only.requires_mathlib());

        // Commented-out Mathlib import does not force Mathlib heap.
        let mut commented = sample_payload(
            "init-2",
            "/- import Mathlib -/\nimport Init\ntheorem goal : True := by trivial\n",
        );
        commented.allowed_imports = Some(BTreeSet::from(["Init".into()]));
        assert!(!commented.requires_mathlib());

        // Real Mathlib import in source (including Basic.lean:578-585 close) forces Mathlib.
        let mut hidden_mathlib = sample_payload(
            "mathlib-1",
            "/-/- -/\nimport Mathlib\n-- -/\ntheorem goal : True := by trivial\n",
        );
        hidden_mathlib.allowed_imports = Some(BTreeSet::from(["Init".into()]));
        assert!(hidden_mathlib.requires_mathlib());

        // Unbalanced comment or omitted allowed_imports fails closed to Mathlib=true.
        let mut unbalanced = sample_payload(
            "mathlib-2",
            "/- unclosed\ntheorem goal : True := by trivial\n",
        );
        unbalanced.allowed_imports = Some(BTreeSet::from(["Init".into()]));
        assert!(unbalanced.requires_mathlib());

        let mut missing_allowlist =
            sample_payload("mathlib-3", "theorem goal : True := by trivial\n");
        missing_allowlist.allowed_imports = None;
        assert!(missing_allowlist.requires_mathlib());
    }

    #[test]
    fn gc_orphans_removes_unreferenced_sidecars_and_keeps_live_ones() {
        let td = tempfile::tempdir().unwrap();
        let store = PayloadStore::new(td.path());
        let live = sample_payload("live-job", "theorem goal : True := by trivial\n");
        let orphan = sample_payload("orphan-job", "theorem goal : True := by trivial\n");
        store.store(&live).unwrap();
        store.store(&orphan).unwrap();
        let live_ids = BTreeSet::from(["live-job".to_owned()]);
        assert_eq!(store.gc_orphans(&live_ids), 1);
        assert!(store.load(&live.request).unwrap().is_some());
        assert!(store.load(&orphan.request).unwrap().is_none());
    }

    fn sample_runner_payload(request_id: &str, job_json: &str) -> RunnerPayload {
        RunnerPayload {
            request: Request {
                schema_version: 1,
                request_id: request_id.into(),
                project_id: "alpha".into(),
                bench_id: "parity-725".into(),
                manifest_version: "0.1.0".into(),
                work_id: "w-1".into(),
                work_version: 1,
                delivery_id: "d-1".into(),
                capability: "lab725:holdout-check".into(),
                environment_id: "runner-v1".into(),
                content_sha256: hex::encode(Sha256::digest(job_json.as_bytes())),
            },
            job_json: job_json.into(),
        }
    }

    #[test]
    fn runner_payload_store_validates_schema_enforces_0600_and_gc_orphans() {
        let td = tempfile::tempdir().unwrap();
        let store = RunnerPayloadStore::new(td.path());
        let job_json = r#"{"schema_version":1,"job_id":"run-1","runner_kind":"lab_probe","params":{"n":10},"timeout_secs":30,"resource_limits":{"max_memory_mb":256,"max_cpus":1,"max_output_bytes":65536,"network":"none"},"request_id":"run-1"}"#;
        let payload = sample_runner_payload("run-1", job_json);
        payload.validate().unwrap();
        store.store(&payload).unwrap();

        assert_eq!(fs::metadata(&store.dir).unwrap().mode() & 0o777, 0o700);
        let path = store.payload_path("run-1");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(store.load(&payload.request).unwrap(), Some(payload.clone()));

        // Symlink rejected via O_NOFOLLOW.
        let target = td.path().join("target.json");
        fs::write(&target, b"{}").unwrap();
        fs::remove_file(&path).unwrap();
        symlink(&target, &path).unwrap();
        assert!(matches!(
            store.load(&payload.request),
            Err(QueueError::CorruptState(_))
        ));

        // Validation rejects lean4:* capability, digest mismatch, network:false, dup keys, request_id mismatch.
        let mut lean_cap = payload.clone();
        lean_cap.request.capability = "lean4:l1".into();
        assert!(lean_cap.validate().is_err());

        let mut bad_hash = payload.clone();
        bad_hash.job_json = format!("{job_json} ");
        assert!(bad_hash.validate().is_err());

        let bad_net = sample_runner_payload("run-1", &job_json.replace("\"none\"", "false"));
        assert!(bad_net.validate().is_err());

        let wrong_rid = sample_runner_payload("run-2", job_json);
        assert!(wrong_rid.validate().is_err());

        // gc_orphans sweeps unreferenced runner payloads.
        store.remove("run-1");
        let live_json = job_json.replace("run-1", "run-live");
        let orphan_json = job_json.replace("run-1", "run-orphan");
        let live = sample_runner_payload("run-live", &live_json);
        let orphan = sample_runner_payload("run-orphan", &orphan_json);
        store.store(&live).unwrap();
        store.store(&orphan).unwrap();
        assert_eq!(store.gc_orphans(&BTreeSet::from(["run-live".into()])), 1);
        assert!(store.load(&live.request).unwrap().is_some());
        assert!(store.load(&orphan.request).unwrap().is_none());
    }
}
