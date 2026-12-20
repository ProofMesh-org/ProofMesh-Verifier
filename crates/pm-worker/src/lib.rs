use pm_verifier_contract::{
    sha256_hex, validate_runner_job, ClaimedVerificationJob, Receipt, RunnerJob,
};
use reqwest::blocking::Client;
use serde_json::{json, Value};
use std::{
    ffi::{OsStr, OsString},
    path::Path,
    sync::atomic::AtomicBool,
    time::Duration,
};
use thiserror::Error;

pub mod inventory;
pub mod lease;
pub mod recovery;
pub use lease::{Lease, State};
pub use recovery::CompletionJournal;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("invalid configuration")]
    Configuration,
    #[error("transport failure")]
    Transport,
    #[error("host returned HTTP {0}")]
    Status(u16),
    #[error("invalid host reply")]
    InvalidReply,
    #[error("retired or unavailable worker")]
    NotReady,
    #[error("completion journal failure")]
    Journal,
    #[error("completion delivery is unconfirmed")]
    Unconfirmed,
    #[error("invalid inventory")]
    InvalidInventory,
}

fn valid_segment(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && !value.contains(['/', '\\'])
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
fn nonce() -> Result<String, Error> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| Error::Configuration)?;
    Ok(hex::encode(b))
}

#[derive(Debug, Clone)]
pub struct Registration {
    pub worker_id: String,
    pub instance_id: String,
    pub ready: bool,
    pub retired: bool,
    pub shared_drafts: bool,
}
impl Registration {
    pub fn new(worker_id: String) -> Result<Self, Error> {
        if !valid_segment(&worker_id) {
            return Err(Error::Configuration);
        }
        Ok(Self {
            worker_id,
            instance_id: nonce()?,
            ready: true,
            retired: false,
            shared_drafts: false,
        })
    }
}

pub struct Host {
    client: Client,
    base: String,
    worker_token: String,
    receipt_token: String,
    journal: Option<CompletionJournal>,
}
impl Host {
    pub fn new(base: &str, token: &str, timeout: Duration) -> Result<Self, Error> {
        Self::new_with_tokens(base, token, token, timeout)
    }
    pub fn new_with_tokens(
        base: &str,
        worker_token: &str,
        receipt_token: &str,
        timeout: Duration,
    ) -> Result<Self, Error> {
        let url = reqwest::Url::parse(base).map_err(|_| Error::Configuration)?;
        let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if (url.scheme() != "https" && !(url.scheme() == "http" && loopback))
            || worker_token.len() < 16
            || receipt_token.len() < 16
            || worker_token.bytes().any(|b| !b.is_ascii_graphic())
            || receipt_token.bytes().any(|b| !b.is_ascii_graphic())
            || timeout.is_zero()
        {
            return Err(Error::Configuration);
        }
        let client = Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| Error::Configuration)?;
        Ok(Self {
            client,
            base: base.trim_end_matches('/').into(),
            worker_token: worker_token.into(),
            receipt_token: receipt_token.into(),
            journal: None,
        })
    }
    pub fn with_journal(mut self, path: &Path) -> Result<Self, Error> {
        self.journal = Some(CompletionJournal::open(path)?);
        Ok(self)
    }
    fn post(&self, path: &str, body: &Value) -> Result<Value, Error> {
        let response = self
            .client
            .post(format!("{}{}", self.base, path))
            .bearer_auth(&self.worker_token)
            .json(body)
            .send()
            .map_err(|_| Error::Transport)?;
        let code = response.status().as_u16();
        let value = response.json().map_err(|_| Error::InvalidReply)?;
        if code / 100 != 2 {
            return Err(Error::Status(code));
        }
        Ok(value)
    }
    fn post_receipt(&self, body: &Value) -> Result<Value, Error> {
        let response = self
            .client
            .post(format!("{}/v1/receipts", self.base))
            .bearer_auth(&self.receipt_token)
            .json(body)
            .send()
            .map_err(|_| Error::Transport)?;
        let code = response.status().as_u16();
        let value = response.json().map_err(|_| Error::InvalidReply)?;
        if code / 100 != 2 {
            return Err(Error::Status(code));
        }
        Ok(value)
    }
    pub fn claim(&self, worker: &str) -> Result<Option<Lease>, Error> {
        let raw = self.post("/v1/claims", &json!({"worker_id":worker,"lease_ttl":300}))?;
        if raw["job"].is_null() {
            return Ok(None);
        }
        let job: ClaimedVerificationJob =
            serde_json::from_value(raw["job"].clone()).map_err(|_| Error::InvalidReply)?;
        let ttl = raw["lease_ttl"]
            .as_u64()
            .filter(|x| *x > 0 && *x <= 86400)
            .ok_or(Error::InvalidReply)?;
        if job.worker_id != worker || job.lease_epoch <= 0 || !job.lease_expires_at.is_finite() {
            return Err(Error::InvalidReply);
        }
        Ok(Some(Lease::new(job, Duration::from_secs(ttl))))
    }
    pub fn renew(&self, lease: &mut Lease) -> Result<(), Error> {
        let reply=self.post(&format!("/v1/leases/{}/renew",lease.job().job_id),&json!({"worker_id":lease.job().worker_id,"lease_epoch":lease.job().lease_epoch,"lease_ttl":300}))?;
        lease.renewed(
            reply["lease_expires_at"]
                .as_u64()
                .ok_or(Error::InvalidReply)?,
        );
        Ok(())
    }
    pub fn receipt(
        &self,
        lease: &mut Lease,
        result: Value,
        authoritative: bool,
        secret: Option<&[u8]>,
    ) -> Result<(), Error> {
        let mut receipt = Receipt {
            job_id: lease.job().job_id.clone(),
            worker_id: lease.job().worker_id.clone(),
            lease_epoch: lease.job().lease_epoch,
            trusted: authoritative,
            outcome: if authoritative {
                if result["ok"] == true {
                    "passed"
                } else {
                    "failed"
                }
            } else {
                "diagnostic"
            }
            .into(),
            result,
            signature: None,
            signer: authoritative.then(|| lease.job().worker_id.clone()),
        };
        if let Some(key) = secret {
            receipt.sign_hmac(key).map_err(|_| Error::Configuration)?
        }
        self.post_receipt(&serde_json::to_value(receipt).map_err(|_| Error::InvalidReply)?)?;
        lease.confirm();
        Ok(())
    }
}
fn execute_runner(job: &ClaimedVerificationJob, workdir: &Path) -> Value {
    let runner: RunnerJob = match serde_json::from_str(&job.source) {
        Ok(value) => value,
        Err(_) => return json!({"ok":false,"backend":"runner-v1","failure_class":"invalid_job"}),
    };
    if validate_runner_job(&runner).is_err() {
        return json!({"ok":false,"backend":"runner-v1","failure_class":"rejected"});
    }
    let Some(command) = job
        .metadata
        .get("command")
        .and_then(Value::as_str)
        .filter(|value| Path::new(value).is_absolute())
    else {
        return json!({"ok":false,"backend":"runner-v1","failure_class":"missing_runner_command"});
    };
    let args: Vec<OsString> = job
        .metadata
        .get("args")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(OsString::from)
                .collect()
        })
        .unwrap_or_default();
    let refs: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    let stop = AtomicBool::new(false);
    let output = match pm_executor::run(
        Path::new(command),
        &refs,
        workdir,
        job.source.as_bytes(),
        pm_executor::Limits {
            timeout: Duration::from_secs(300),
            output_bytes: 1024 * 1024,
            address_space_bytes: 8 * 1024 * 1024 * 1024,
        },
        &stop,
    ) {
        Ok(value) => value,
        Err(_) => return json!({"ok":false,"backend":"runner-v1","failure_class":"environment"}),
    };
    let diagnostic = String::from_utf8_lossy(&output.diagnostic)
        .chars()
        .take(8192)
        .collect::<String>();
    match output.termination {
        pm_executor::Termination::Exited(status) if status.success() => {
            json!({"ok":true,"backend":"runner-v1","status":"passed","result_sha256":sha256_hex(diagnostic.as_bytes()),"diagnostic":diagnostic,"offline":false})
        }
        pm_executor::Termination::TimedOut | pm_executor::Termination::OutputLimit => {
            json!({"ok":false,"backend":"runner-v1","status":"failed","failure_class":"resource_limit","diagnostic":diagnostic})
        }
        _ => {
            json!({"ok":false,"backend":"runner-v1","status":"failed","failure_class":"runner_failed","diagnostic":diagnostic})
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_once(
    base: &str,
    worker_token: &str,
    receipt_token: &str,
    worker_id: &str,
    lean: &Path,
    workdir: &Path,
    authoritative: bool,
    hmac_secret: Option<&[u8]>,
) -> Result<bool, Error> {
    let host = Host::new_with_tokens(base, worker_token, receipt_token, Duration::from_secs(35))?;
    let mut lease = match host.claim(worker_id)? {
        Some(v) => v,
        None => return Ok(false),
    };
    let report = if lease.job().kind == "lab_runner_v1" {
        execute_runner(lease.job(), workdir)
    } else {
        let imports = lease.job().allowed_imports.iter().cloned().collect();
        let result = pm_executor::verify_source(
            &lease.job().source,
            lean,
            workdir,
            &imports,
            Duration::from_secs(30),
        );
        json!({"ok":result.ok,"guard_ok":result.guard_ok,"compiler_checked":result.compiler_checked,"backend":"lean","execution_class":result.execution_class.map(|c|c.as_str()),"diagnostic":result.diagnostic})
    };
    host.receipt(&mut lease, report, authoritative, hmac_secret)?;
    Ok(true)
}
