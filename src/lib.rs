use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Component, Path};

pub type HmacSha256 = Hmac<Sha256>;
pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_LEASE_SECONDS: u64 = 86_400;
pub const MAX_INVENTORY_PARTS: u16 = 1024;
pub const MAX_STAGED_INVENTORY_BYTES: usize = 32 * 1024 * 1024;
pub const INVENTORY_FIELDS: [&str; 6] = [
    "modules",
    "module_builds",
    "imports",
    "artifacts",
    "toolchains",
    "packages",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecutionClass {
    LeanDiag,
    ResourceLimit,
    EnvFault,
    Transport,
}
impl ExecutionClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LeanDiag => "LEAN_DIAG",
            Self::ResourceLimit => "RESOURCE_LIMIT",
            Self::EnvFault => "ENV_FAULT",
            Self::Transport => "TRANSPORT",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub job_id: String,
    pub request_id: String,
    pub delivery_id: String,
    pub kind: String,
    pub backend: String,
    pub source: String,
    #[serde(default)]
    pub expected_signature: Option<String>,
    #[serde(default)]
    pub target_module: Option<String>,
    #[serde(default)]
    pub allowed_imports: Vec<String>,
    #[serde(default)]
    pub allow_sorry: bool,
    #[serde(default)]
    pub max_attempts: u32,
    #[serde(default)]
    pub metadata: Value,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClaimedVerificationJob {
    pub job_id: String,
    pub kind: String,
    pub backend: String,
    pub job_class: String,
    pub memory_tier: String,
    pub source: String,
    pub expected_signature: Option<String>,
    pub allow_sorry: bool,
    pub target_module: Option<String>,
    pub allowed_imports: Vec<String>,
    pub required_imports: Vec<String>,
    pub required_modules: Vec<String>,
    pub overlay_modules: Vec<String>,
    pub overlay_profile: Option<String>,
    pub audit_target: Option<String>,
    pub task_id: Option<String>,
    pub node_id: Option<String>,
    pub worker_id: String,
    pub lease_epoch: i32,
    pub lease_expires_at: f64,
    pub attempts: i32,
    pub max_attempts: i32,
    #[serde(default)]
    pub metadata: Value,
    pub priority: i32,
    pub trust_tier: String,
}
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InventoryBatch {
    pub id: String,
    pub index: u16,
    pub total: u16,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub job_id: String,
    pub worker_id: String,
    pub lease_epoch: i32,
    pub trusted: bool,
    pub outcome: String,
    pub result: Value,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub signer: Option<String>,
}
impl Receipt {
    pub fn signing_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&json!({"job_id":self.job_id,"worker_id":self.worker_id,"lease_epoch":self.lease_epoch,"trusted":self.trusted,"outcome":self.outcome,"result":self.result,"signer":self.signer})).unwrap_or_default()
    }
    pub fn sign_hmac(&mut self, secret: &[u8]) -> Result<(), &'static str> {
        let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| "invalid hmac key")?;
        mac.update(&self.signing_bytes());
        self.signature = Some(hex::encode(mac.finalize().into_bytes()));
        Ok(())
    }
    pub fn verify_hmac(&self, secret: &[u8]) -> bool {
        let Some(sig) = self.signature.as_deref() else {
            return false;
        };
        let Ok(bytes) = hex::decode(sig) else {
            return false;
        };
        let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
            return false;
        };
        mac.update(&self.signing_bytes());
        mac.verify_slice(&bytes).is_ok()
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateDependency {
    pub module: String,
    pub sha256: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateArtifact {
    pub source_sha256: String,
    pub sha256: String,
    pub bytes: Vec<u8>,
    pub dependencies: Vec<CertificateDependency>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
pub fn valid_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(&b))
        && !value.starts_with('.')
}
pub fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn valid_artifact_path(value: &str) -> bool {
    if value.is_empty() || value.starts_with('/') || value.contains('\\') {
        return false;
    };
    Path::new(value)
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
}
pub fn strict_lean_tokens(source: &str) -> Vec<String> {
    ["sorry", "admit", "axiom", "unsafe", "implemented_by"]
        .into_iter()
        .filter(|word| {
            source
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|part| part == *word)
        })
        .map(str::to_owned)
        .collect()
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema_version: u8,
    request_id: String,
    project_id: String,
    bench_id: String,
    manifest_version: String,
    work_id: String,
    work_version: u64,
    delivery_id: String,
    capability: String,
    environment_id: String,
    content_sha256: String,
}
fn identifier(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_:.".contains(&c))
}
pub fn preview(bytes: &[u8]) -> Option<Value> {
    let req: Request = serde_json::from_slice(bytes).ok()?;
    if req.schema_version != 1
        || req.work_version == 0
        || ![
            &req.request_id,
            &req.project_id,
            &req.bench_id,
            &req.manifest_version,
            &req.work_id,
            &req.delivery_id,
            &req.capability,
            &req.environment_id,
        ]
        .iter()
        .all(|id| identifier(id))
        || !valid_sha256(&req.content_sha256)
    {
        return None;
    }
    Some(json!({"request":req,"mode":"offline","execution":"not_run","verdict":null}))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerJob {
    pub schema_version: u8,
    pub job_id: String,
    pub runner: String,
    pub config: Value,
    pub config_sha256: String,
    #[serde(default)]
    pub artifacts: Vec<RunnerArtifact>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerArtifact {
    pub path: String,
    pub sha256: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerResult {
    pub schema_version: u8,
    pub job_id: String,
    pub status: String,
    pub failure_class: Option<String>,
    pub result_sha256: String,
    pub artifacts: Vec<RunnerArtifact>,
    pub offline: bool,
}
pub fn validate_runner_job(job: &RunnerJob) -> Result<(), &'static str> {
    if job.schema_version != 1
        || !valid_id(&job.job_id)
        || job.runner.is_empty()
        || !valid_sha256(&job.config_sha256)
    {
        return Err("invalid runner job");
    }
    for a in &job.artifacts {
        if !valid_artifact_path(&a.path) || !valid_sha256(&a.sha256) {
            return Err("invalid artifact path or digest");
        }
    }
    Ok(())
}
pub fn validate_runner_result(result: &RunnerResult) -> Result<(), &'static str> {
    if result.schema_version != 1
        || !valid_id(&result.job_id)
        || !matches!(result.status.as_str(), "passed" | "failed" | "rejected")
        || !valid_sha256(&result.result_sha256)
        || result.offline && result.status == "passed"
    {
        return Err("invalid runner result");
    }
    for a in &result.artifacts {
        if !valid_artifact_path(&a.path) || !valid_sha256(&a.sha256) {
            return Err("invalid artifact path or digest");
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
pub struct SanitizedHardware {
    pub value: Value,
    pub collected_at: f64,
}
pub fn sanitize_hardware(raw: &Value, now: f64) -> Option<SanitizedHardware> {
    let o = raw.as_object()?;
    let at = o.get("collected_at")?.as_f64()?;
    if !at.is_finite() || !now.is_finite() || at > now + 300.0 {
        return None;
    }
    Some(SanitizedHardware {
        value: json!({"collected_at":at,"cpu":o.get("cpu"),"memory":o.get("memory"),"container":o.get("container"),"disk":o.get("disk"),"system":o.get("system")}),
        collected_at: at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receipt_hmac_binds_fields() {
        let mut r = Receipt {
            job_id: "j".into(),
            worker_id: "w".into(),
            lease_epoch: 1,
            trusted: true,
            outcome: "passed".into(),
            result: json!({"ok":true}),
            signature: None,
            signer: Some("w".into()),
        };
        r.sign_hmac(b"secret").unwrap();
        assert!(r.verify_hmac(b"secret"));
        r.outcome = "failed".into();
        assert!(!r.verify_hmac(b"secret"));
    }
    #[test]
    fn artifacts_reject_traversal() {
        assert!(!valid_artifact_path("../secret"));
        assert!(!valid_artifact_path("a/../../secret"));
        assert!(valid_artifact_path("out/result.json"));
    }
}
