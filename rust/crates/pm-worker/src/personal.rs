//! One personal or explicitly opted-in shared draft L1 slot. The operator owns the isolated compiler environment.
use crate::{
    inventory::{Heartbeat, LocalInventory},
    lease::State,
    transport::Host,
    Error, Registration,
};
use pm_domain::ClaimedVerificationJob;
use pm_executor::{
    capacity::{Reservation, ReservationLedger},
    guard::MAX_PROOF_BYTES,
    verification::{Module, Verifier},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const MATHLIB: &str = "fc4f59e577feb1a4956671bc04ac18aaaf8cd842";
const MANIFEST: &str = "11887e45895bc6c521059db7957e78e9fd7aec1884e8c931db4a42be6c1af9b5";

pub struct Personal<'a> {
    host: Host,
    reg: Registration,
    verifier: Verifier<'a>,
    ledger: ReservationLedger,
    admission_blocked: bool,
    checked: Option<Instant>,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Idle,
    Paused,
    Confirmed,
    Duplicate,
}
impl<'a> Personal<'a> {
    pub fn new(host: Host, worker: String, verifier: Verifier<'a>) -> Result<Self, Error> {
        if worker.len() > 80
            || !worker
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            || !worker
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            || verifier.lake.is_none()
        {
            return Err(Error::Configuration);
        }
        if !host.pending_completions(&worker)?.is_empty() {
            return Err(Error::Unconfirmed);
        }
        let (budget, _) = pm_executor::resources::sample_budget(
            std::path::Path::new("/proc"),
            std::path::Path::new("/sys/fs/cgroup"),
        );
        if budget.cpu_millis != 0
            && pm_executor::settings::resolve_lean_threads(
                Some(verifier.threads),
                u16::try_from(std::thread::available_parallelism().map_or(1, usize::from))
                    .unwrap_or(u16::MAX),
                budget.cpu_millis,
            )
            .is_err()
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            host,
            reg: Registration::new(worker)?,
            verifier,
            ledger: ReservationLedger::new(budget),
            admission_blocked: false,
            checked: None,
        })
    }
    /// Only the pinned Mathlib checkout in an externally isolated participant is supported.
    pub fn shared_drafts(
        host: Host,
        worker: String,
        verifier: Verifier<'a>,
    ) -> Result<Self, Error> {
        use sha2::{Digest, Sha256};
        let project = verifier.directory;
        if crate::transport::local_memory()
            .total_bytes
            .is_none_or(|n| n < 16 << 30)
            || verifier.baseline.lean_toolchain != "leanprover/lean4:v4.36.0"
            || verifier.baseline.project_revision != MATHLIB
            || verifier.memory_mb < 8192
            || verifier.baseline.lake_manifest_sha256 != MANIFEST
            || !project.join(".lake/build/lib/lean/Mathlib.olean").is_file()
            || std::fs::read_to_string(project.join(".proofmesh-revision"))
                .map_err(|_| Error::Configuration)?
                .trim()
                != MATHLIB
            || std::fs::read_to_string(project.join("lean-toolchain"))
                .map_err(|_| Error::Configuration)?
                .trim()
                != verifier.baseline.lean_toolchain
            || format!(
                "{:x}",
                Sha256::digest(
                    std::fs::read(project.join("lake-manifest.json"))
                        .map_err(|_| Error::Configuration)?
                )
            ) != MANIFEST
        {
            return Err(Error::Configuration);
        }
        let mut node = Self::new(host, worker, verifier)?;
        node.reg.shared_drafts = true;
        Ok(node)
    }
    fn heartbeat(&mut self, result: Option<&Value>) -> Result<Value, Error> {
        let mut hb = Heartbeat::for_registration(&self.reg, "none");
        hb.inventory = Some(inventory(&self.verifier, self.reg.shared_drafts));
        let check = hb.selfcheck.as_mut().ok_or(Error::Configuration)?;
        check.start = self.checked.is_none() && result.is_none();
        check.result = result;
        let mut payload = hb.payload()?;
        // No overlays in either draft mode.
        payload["capabilities"]["overlay_profiles"] = json!({});
        let reply = self.host.heartbeat(&mut self.reg, payload)?;
        if reply["protocol_version"] != 1
            || (self.reg.shared_drafts && reply["participant_shared_drafts"] != true)
        {
            return Err(Error::InvalidReply);
        }
        Ok(reply)
    }
    pub fn tick(&mut self, stop: &AtomicBool) -> Result<Outcome, Error> {
        if self.admission_blocked {
            return Ok(Outcome::Paused);
        }
        if stop.load(Ordering::Acquire) {
            return Ok(Outcome::Paused);
        }
        if !self.host.pending_completions(&self.reg.worker)?.is_empty() {
            return Err(Error::Unconfirmed);
        }
        if self
            .checked
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(900))
        {
            self.checked = None;
        }
        let mut reply = self.heartbeat(None)?;
        if self.reg.pressure.paused() || reply["broadcasts"]["schedule"]["mode"] == "pause" {
            return Ok(Outcome::Paused);
        }
        if self.checked.is_none() || !self.reg.ready {
            if self.checked.take().is_some() {
                // Re-send heartbeat with selfcheck_start=true so the Host
                // issues/extends a fresh challenge window before we compile.
                reply = self.heartbeat(None)?;
                if self.reg.pressure.paused() || reply["broadcasts"]["schedule"]["mode"] == "pause"
                {
                    return Ok(Outcome::Paused);
                }
            }
            let challenge = &reply["selfcheck_challenge"];
            let plan = challenge["environments"]
                .as_object()
                .ok_or(Error::InvalidReply)?;

            let identity = inventory(&self.verifier, self.reg.shared_drafts).environment_id()?;
            let toolchain = self.verifier.baseline.lean_toolchain;
            let id = challenge["id"]
                .as_str()
                .filter(|s| {
                    s.len() == 32
                        && s.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
                .ok_or(Error::InvalidReply)?;
            let paths: &[(&str, &[&str])] = if self.reg.shared_drafts {
                &[("L1", &["Lean"]), ("L1_MATHLIB", &["Lean", "Mathlib"])]
            } else {
                &[("L1", &["Lean"])]
            };
            if plan.len() != paths.len() {
                return Err(Error::InvalidReply);
            }
            for &(path, imports) in paths {
                let env = plan.get(path).ok_or(Error::InvalidReply)?;
                if env["backend"] != "lean"
                    || env["instance"] != self.reg.instance
                    || env["sandbox"] != "none"
                    || env["toolchain"] != toolchain
                    || env["environment_id"] != identity
                    || env["imports"] != json!(imports)
                    || !env["baseline"].is_null()
                    || env["mathlib_rev"] != json!(self.reg.shared_drafts.then_some(MATHLIB))
                {
                    return Err(Error::InvalidReply);
                }
            }
            let started = Instant::now();
            let mut result = json!({"id":id,"checks":{}});
            let mut passed = true;
            for &(path, imports) in paths {
                if stop.load(Ordering::Acquire) {
                    return Ok(Outcome::Paused);
                }
                let before = Instant::now();
                let imports_owned: Vec<String> = imports.iter().map(|s| (*s).to_string()).collect();
                let memory_mb = self.verifier.memory_mb;
                if pm_executor::settings::needs_mathlib("", &imports_owned, true)
                    && memory_mb < 8192
                {
                    return Err(Error::Configuration);
                }
                let reservation = match self.reserve(memory_mb) {
                    Some(reservation) => reservation,
                    None => {
                        eprintln!(
                            "personal admission paused: insufficient local CPU or memory budget"
                        );
                        return Ok(Outcome::Paused);
                    }
                };
                let measured = self.verifier.check_environment(imports, stop);
                drop(reservation);
                if stop.load(Ordering::Acquire) {
                    return Ok(Outcome::Paused);
                }
                passed &= measured.is_ok();
                result["checks"][path] = json!({"ok":measured.is_ok(),"execution_class":measured.as_ref().err().map(|e|e.as_str()),"duration_ms":before.elapsed().as_millis() as u64,"local_environment_id":identity,"lean_version":measured.as_ref().ok(),"reported_toolchain":toolchain});
            }
            self.heartbeat(Some(&result))?;
            if !passed || !self.reg.ready {
                return Err(Error::NotReady);
            }
            self.checked = Some(started);
        }
        if stop.load(Ordering::Acquire) {
            return Ok(Outcome::Paused);
        }
        let shared = self.reg.shared_drafts;
        let memory_mb = self.verifier.memory_mb;
        let Some(mut reservation) = self.reserve(memory_mb) else {
            eprintln!("personal admission paused: insufficient local CPU or memory budget");
            return Ok(Outcome::Paused);
        };
        let verifier = &self.verifier;
        let ledger = &self.ledger;
        let mut blocked = false;
        let result = run_draft_checked(
            &self.host,
            &mut self.reg,
            stop,
            |job, reg| {
                let needs_mathlib =
                    pm_executor::settings::needs_mathlib("", &job.allowed_imports, true);
                let memory_mb = verifier.memory_mb;
                let (budget, fresh) = pm_executor::resources::sample_budget(
                    std::path::Path::new("/proc"),
                    std::path::Path::new("/sys/fs/cgroup"),
                );
                ledger.update_budget(budget);
                let need = pm_executor::resources::lean_need(
                    verifier.threads,
                    memory_mb,
                    budget.cpu_millis,
                );
                reg.sample_capacity(Instant::now(), || fresh);
                if reg.pressure.paused()
                    || pm_executor::settings::resolve_lean_threads(
                        Some(verifier.threads),
                        u16::MAX,
                        budget.cpu_millis,
                    )
                    .is_err()
                    || fresh.cgroup_read_error
                    || (needs_mathlib && memory_mb < 8192)
                    || reservation.adjust(need, fresh.available_bytes).is_err()
                {
                    eprintln!("personal admission paused after claim: local budget shrank; task left unstarted");
                    blocked = true;
                    return false;
                }
                true
            },
            |job, flag| execute(verifier, job, flag, shared),
        );
        self.admission_blocked |= blocked;
        drop(reservation);
        let (budget, _) = pm_executor::resources::sample_budget(
            std::path::Path::new("/proc"),
            std::path::Path::new("/sys/fs/cgroup"),
        );
        self.ledger.update_budget(budget);
        result
    }

    fn reserve(&mut self, memory_mb: u32) -> Option<Reservation> {
        let (budget, sample) = pm_executor::resources::sample_budget(
            std::path::Path::new("/proc"),
            std::path::Path::new("/sys/fs/cgroup"),
        );
        self.ledger.update_budget(budget);
        self.reg.sample_capacity(Instant::now(), || sample);
        if self.reg.pressure.paused()
            || pm_executor::settings::resolve_lean_threads(
                Some(self.verifier.threads),
                u16::MAX,
                budget.cpu_millis,
            )
            .is_err()
            || budget.memory_bytes == 0
            || sample.cgroup_read_error
        {
            return None;
        }
        let cpu = budget.cpu_millis;
        let need = pm_executor::resources::lean_need(self.verifier.threads, memory_mb, cpu);
        self.ledger.try_reserve(need, sample.available_bytes).ok()
    }
}

/// One synchronous claim after registration and self-check. The slot is free
/// when this returns. Only a validated input can reach the execution callback.
#[cfg(test)]
pub(crate) fn run_draft(
    host: &Host,
    reg: &mut Registration,
    stop: &AtomicBool,
    run: impl FnOnce(&ClaimedVerificationJob, &AtomicBool) -> Value + Send,
) -> Result<Outcome, Error> {
    run_draft_checked(host, reg, stop, |_, _| true, run)
}

/// Personal has no resource-decline endpoint. Returning None leaves the newly
/// claimed task unstarted and uncompleted; the caller stops further claims so
/// the Host lease can expire without manufacturing a verification result.
pub(crate) fn run_draft_checked(
    host: &Host,
    reg: &mut Registration,
    stop: &AtomicBool,
    admit: impl FnOnce(&ClaimedVerificationJob, &mut Registration) -> bool,
    run: impl FnOnce(&ClaimedVerificationJob, &AtomicBool) -> Value + Send,
) -> Result<Outcome, Error> {
    let Some((mut lease, invalid)) = host.claim_draft(reg)? else {
        return Ok(Outcome::Idle);
    };
    match lease.state(Instant::now()) {
        State::Confirmed => return Ok(Outcome::Duplicate),
        State::Unconfirmed => return Err(Error::Unconfirmed),
        State::Lost => return Err(Error::NotReady),
        State::Running => {}
    }
    let report = if let Some(field) = invalid {
        crate::lease::wire::failure(field)
    } else {
        let job = lease.job().clone();
        if !admit(&job, reg) {
            lease.cancel();
            return Ok(Outcome::Paused);
        }
        host.supervise(&mut lease, stop, |flag| run(&job, flag))?
    };
    if stop.load(Ordering::Acquire) {
        lease.cancel();
        return Err(Error::NotReady);
    }
    if let Err(error) = host.complete(&mut lease, report) {
        if !host.pending_completions(&reg.worker)?.is_empty() {
            return Err(Error::Unconfirmed);
        }
        return Err(error);
    }
    Ok(Outcome::Confirmed)
}

fn inventory<'a>(v: &Verifier<'a>, shared: bool) -> LocalInventory<'a> {
    LocalInventory {
        toolchain: Some(v.baseline.lean_toolchain),
        mathlib_available: Some(shared),
        mathlib_rev: shared.then_some(MATHLIB),
        modules: Some(&[]),
        module_builds: Some(&[]),
    }
}
fn execute(
    v: &Verifier<'_>,
    job: &ClaimedVerificationJob,
    stop: &AtomicBool,
    shared: bool,
) -> Value {
    let unsupported = || json!({"ok":false,"backend":"lean","guard_ok":false,"compiler_checked":false,"execution_class":"ENV_FAULT","diagnostic":"verifier dependency missing: unsupported draft job","duration_ms":0});
    let Some(sig) = job.expected_signature.as_deref() else {
        return unsupported();
    };
    if job.memory_tier != "8g"
        || job.source.len() > MAX_PROOF_BYTES
        || !job.overlay_modules.is_empty()
        || job.overlay_profile.is_some()
        || !job.required_modules.is_empty()
        || !job.required_imports.is_empty()
        || job.audit_target.is_some()
        || job
            .allowed_imports
            .iter()
            .any(|name| !shared || !matches!(name.as_str(), "Lean" | "Mathlib"))
    {
        return unsupported();
    }
    let module = Module {
        source: &job.source,
        signatures: &[sig],
        allowed_imports: &job.allowed_imports.iter().cloned().collect::<BTreeSet<_>>(),
        target_module: job.target_module.as_deref(),
    };
    let start = Instant::now();
    let (ok, guard, checked, class, diagnostic, digest) = if job.allow_sorry {
        let r = v.verify_template(&module, stop);
        (
            r.elaborated,
            r.guard_ok,
            r.compiler_checked,
            r.execution_class,
            r.diagnostic,
            r.lean_error_digest,
        )
    } else {
        let r = v.verify(&module, stop);
        (
            r.ok,
            r.guard_ok,
            r.compiler_checked,
            r.execution_class,
            r.diagnostic,
            r.lean_error_digest,
        )
    };
    let fact = match (checked, ok, job.allow_sorry) {
        (false, _, _) => "",
        (true, false, _) => "Lean rejected the generated source",
        (true, true, true) => "Lean elaborated a draft with placeholders permitted",
        _ => "Lean compiled the frozen theorem",
    };
    json!({"ok":ok,"guard_ok":guard,"compiler_checked":checked,"backend":"lean","execution_class":class.map(|c|c.as_str()),"diagnostic":diagnostic,"lean_error_digest":digest,"verifiable_fact":fact,"duration_ms":start.elapsed().as_millis() as u64,"errors":if ok{vec![]}else{vec![diagnostic.as_str()]}})
}
