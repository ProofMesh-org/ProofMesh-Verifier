//! Volunteer Lean drafts only. No access to the trusted queue, signing key,
//! operator execution plans, or proof commits. Losing this process loses only
//! transient draft work. Callers must resubmit after a restart.
use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode as Code},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use pm_verifier_contract::protocol::{
    format_lease_id, ExecutionLease, FailureClass, Outcome, Receipt, Request,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    env,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

type App = Arc<Server>;
struct Server {
    http: reqwest::Client,
    host_port: u16,
    submit: String,
    pool: Mutex<Pool>,
}

#[derive(Default)]
struct Pool {
    workers: HashMap<String, Worker>,
    pending: VecDeque<Job>,
    results: HashMap<String, DraftResult>,
    last_bridge_claim_at: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct DraftResult {
    outcome: Outcome,
    failure_class: Option<FailureClass>,
    detail: Option<String>,
    completed_at: u64,
}
#[derive(Default)]
struct Worker {
    member_id: Option<String>,
    last_seen: u64,
    ready: bool,
    send_memory_mb: bool,
    client_sets_memory_mb: bool,
    active: Option<Assignment>,
    jobs_completed: u64,
    jobs_failed: u64,
}
struct Assignment {
    job: Job,
    lease: ExecutionLease,
    claimed: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    source: String,
    signatures: Vec<String>,
    #[serde(default)]
    allow_sorry: bool,
}
struct Job {
    request: Request,
    draft: Draft,
    probe: bool,
    created: u64,
    attempt: u32,
    failed_workers: Vec<String>,
}

fn contains_sorry_word(source: &str) -> bool {
    let bytes = source.as_bytes();
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    source.match_indices("sorry").any(|(pos, _)| {
        (pos == 0 || !word(bytes[pos - 1])) && bytes.get(pos + 5).is_none_or(|b| !word(*b))
    })
}

fn worker_family_key(id: &str) -> &str {
    // `legacy-<24hex>-<8hex>` -> `legacy-<24hex>` so retries prefer another worker.
    if let Some(rest) = id.strip_prefix("legacy-") {
        if let Some((base, _)) = rest.split_once('-') {
            return &id[..7 + base.len()];
        }
    }
    id
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn random() -> u64 {
    let mut b = [0; 8];
    getrandom::getrandom(&mut b).expect("OS randomness unavailable");
    u64::from_be_bytes(b)
}
impl Job {
    fn new(draft: Draft, probe: bool) -> Self {
        let id = format!("draft-{:016x}{:016x}", random(), random());
        let request = Request {
            schema_version: 1,
            request_id: id.clone(),
            delivery_id: id.clone(),
            work_id: id,
            project_id: "draft".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_version: 1,
            environment_id: "lean436".into(),
            capability: "lean4:l1".into(),
            content_sha256: hex::encode(Sha256::digest(draft.source.as_bytes())),
        };
        Self {
            request,
            draft,
            probe,
            created: now(),
            attempt: 0,
            failed_workers: Vec::new(),
        }
    }
    fn probe() -> Self {
        let signature = format!("theorem participant_probe : {} + 1 > 0", random() % 1000);
        Self::new(
            Draft {
                source: format!("{signature} := by decide\n"),
                signatures: vec![signature],
                allow_sorry: false,
            },
            true,
        )
    }
    fn assign(mut self, id: &str) -> Assignment {
        self.attempt += 1;
        let start = now();
        let lease = ExecutionLease {
            lease_id: format_lease_id(random()),
            worker_id: id.to_owned(),
            request_id: self.request.request_id.clone(),
            epoch: self.attempt.into(),
            attempt: self.attempt,
            acquired_at: start,
            expires_at: start + 120,
        };
        Assignment {
            job: self,
            lease,
            claimed: false,
        }
    }
}

fn bearer(headers: &HeaderMap) -> Result<&str, Code> {
    let mut values = headers.get_all("authorization").iter();
    let value = values
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .ok_or(Code::UNAUTHORIZED)?;
    if values.next().is_some() {
        return Err(Code::UNAUTHORIZED);
    }
    Ok(value)
}
impl Server {
    // The PAT never leaves the origin. Check the actual role and revocation
    // against the loopback Host before every worker operation.
    async fn worker(&self, h: &HeaderMap) -> Result<(String, Option<String>), Code> {
        let pat = bearer(h)?;
        if !pat.starts_with("pmt_") {
            return Err(Code::UNAUTHORIZED);
        }
        let resp = self
            .http
            .get(format!("http://127.0.0.1:{}/api/health", self.host_port))
            .bearer_auth(pat)
            .send()
            .await
            .map_err(|_| Code::BAD_GATEWAY)?;
        if resp.status() == Code::TOO_MANY_REQUESTS {
            return Err(Code::TOO_MANY_REQUESTS);
        }
        if !resp.status().is_success() {
            return Err(if resp.status().is_server_error() {
                Code::BAD_GATEWAY
            } else {
                Code::UNAUTHORIZED
            });
        }
        let health: Value = resp.json().await.map_err(|_| Code::BAD_GATEWAY)?;
        if health["ok"] != true || health["role"] != "draft_verifier" {
            return Err(Code::FORBIDDEN);
        }
        let member_id = health["member_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 64)
            .map(ToOwned::to_owned);
        Ok((hex::encode(Sha256::digest(pat.as_bytes())), member_id))
    }
    fn operator(&self, h: &HeaderMap) -> Result<(), Code> {
        if !bool::from(self.submit.as_bytes().ct_eq(bearer(h)?.as_bytes())) {
            return Err(Code::FORBIDDEN);
        }
        Ok(())
    }
}
struct BridgeClaimedJob {
    request: Request,
    lease: ExecutionLease,
    source: String,
    signatures: Vec<String>,
    allow_sorry: bool,
}
impl Pool {
    fn reap(&mut self) {
        let t = now();
        self.results
            .retain(|_, res| t.saturating_sub(res.completed_at) < 1800);
        for w in self.workers.values_mut() {
            if w.active.as_ref().is_some_and(|a| a.lease.expires_at <= t) {
                let job = w.active.take().unwrap().job;
                if !job.probe {
                    if job.attempt < 3 {
                        self.pending.push_front(job);
                    } else {
                        self.results.insert(
                            job.request.request_id,
                            DraftResult {
                                outcome: Outcome::InfraFault,
                                failure_class: Some(FailureClass::Timeout),
                                detail: Some("draft verification lease expired".into()),
                                completed_at: t,
                            },
                        );
                    }
                }
            }
        }
        self.pending.retain(|j| t.saturating_sub(j.created) < 1800);
        self.workers
            .retain(|_, w| w.active.is_some() || t.saturating_sub(w.last_seen) < 300);
    }
    fn active(&mut self, id: &str) -> Result<&mut Assignment, Code> {
        self.workers
            .get_mut(id)
            .and_then(|w| w.active.as_mut())
            .filter(|a| a.lease.expires_at > now())
            .ok_or(Code::CONFLICT)
    }
    fn plan(
        &mut self,
        id: &str,
        member_id: Option<String>,
        supports_allow_sorry: bool,
        client_sets_memory_mb: bool,
    ) -> Result<Response, Code> {
        self.reap();
        let t = now();
        if self.workers.len() >= 1024 && !self.workers.contains_key(id) {
            return Err(Code::TOO_MANY_REQUESTS);
        }
        let bridge_online =
            self.last_bridge_claim_at > 0 && t.saturating_sub(self.last_bridge_claim_at) < 60;
        let has_active = self.workers.get(id).is_some_and(|w| w.active.is_some());
        let is_ready = self.workers.get(id).is_some_and(|w| w.ready);
        let next_job = if has_active {
            None
        } else if !is_ready {
            Some(Job::probe())
        } else if supports_allow_sorry {
            self.pending.pop_front()
        } else {
            // Legacy participant-v3.1 containers reject `allow_sorry` fields and
            // cannot elaborate `sorry` placeholders or return Lean diagnostics.
            // Never hand them a `sorry` draft, and give diagnostic-capable bridge
            // workers a brief head start on non-sorry drafts while online.
            let pos = self.pending.iter().position(|j| {
                !(j.draft.allow_sorry && contains_sorry_word(&j.draft.source))
                    && (!bridge_online || t.saturating_sub(j.created) >= 5)
            });
            pos.and_then(|idx| self.pending.remove(idx))
        };
        let w = self.workers.entry(id.to_owned()).or_default();
        if let Some(member) = member_id {
            w.member_id = Some(member);
        }
        w.client_sets_memory_mb = client_sets_memory_mb;
        if client_sets_memory_mb {
            w.send_memory_mb = false;
        }
        w.last_seen = t;
        if w.active.is_none() {
            let Some(job) = next_job else {
                return Ok(Code::NO_CONTENT.into_response());
            };
            w.active = Some(job.assign(id));
        }
        let a = w.active.as_ref().unwrap();
        if a.claimed {
            return Err(Code::CONFLICT);
        }
        let j = &a.job;
        // Only Lean source and frozen declarations cross this boundary.
        // Executables and local workspace paths are fixed inside the image.
        let name = hex::encode(Sha256::digest(j.request.request_id.as_bytes()));
        let mut body = json!({
            "request": j.request,
            "source": j.draft.source,
            "signatures": j.draft.signatures,
            "allowed_imports": ["Mathlib"],
        });
        if w.send_memory_mb && !w.client_sets_memory_mb {
            body["memory_mb"] = json!(8192);
        }
        if supports_allow_sorry {
            body["allow_sorry"] = json!(j.draft.allow_sorry);
        }
        Ok(([("x-plan-file", name)], Json(body)).into_response())
    }
    fn complete(&mut self, id: &str, r: Receipt) -> Result<Code, Code> {
        let a = self.active(id)?;
        let expected = Receipt::from_request_and_lease(
            &a.job.request,
            &a.lease,
            r.outcome,
            r.failure_class,
            matches!(r.outcome, Outcome::Passed | Outcome::Failed),
            r.detail.clone(),
        );
        if !a.claimed || r.outcome == Outcome::NotRun || r.validate().is_err() || r != expected {
            return Err(Code::CONFLICT);
        }
        let worker = self.workers.get_mut(id).unwrap();
        worker.last_seen = now();
        let mut job = worker.active.take().unwrap().job;
        let is_legacy = id.starts_with("legacy-");
        if job.probe {
            worker.ready = r.outcome == Outcome::Passed;
            if !worker.ready {
                // Start without `memory_mb` so pre-615ade4 containers (whose
                // `LeanPlan` uses `deny_unknown_fields` without `memory_mb`) pass
                // probe immediately without crashing on `load_plan`. Newer
                // `participant-v3.1.0+` containers parse cleanly, fail
                // `validate_lean_plan` for Mathlib (< 8192 MiB), and report
                // `InfraFault` immediately; flipping `send_memory_mb = true`
                // makes their very next probe pass with 8192 MiB.
                if r.outcome == Outcome::InfraFault
                    && !worker.send_memory_mb
                    && !worker.client_sets_memory_mb
                {
                    worker.send_memory_mb = true;
                }
                return Err(Code::UNPROCESSABLE_ENTITY);
            }
        } else if r.outcome == Outcome::InfraFault && job.attempt < 3 {
            if !is_legacy {
                worker.ready = false;
            }
            worker.jobs_failed = worker.jobs_failed.saturating_add(1);
            let fam = worker_family_key(id).to_owned();
            if !job.failed_workers.contains(&fam) {
                job.failed_workers.push(fam);
            }
            self.pending.push_back(job);
        } else {
            if r.outcome == Outcome::Passed {
                worker.jobs_completed = worker.jobs_completed.saturating_add(1);
            } else {
                worker.jobs_failed = worker.jobs_failed.saturating_add(1);
            }
            // Never propagate a volunteer's "trusted" flag or sign its result.
            self.results.insert(
                r.request_id,
                DraftResult {
                    outcome: r.outcome,
                    failure_class: r.failure_class,
                    detail: r.detail,
                    completed_at: now(),
                },
            );
        }
        if is_legacy {
            self.workers.remove(id);
        }
        Ok(Code::NO_CONTENT)
    }
    fn bridge_claim(&mut self, id: &str) -> Result<Option<BridgeClaimedJob>, Code> {
        self.reap();
        let t = now();
        self.last_bridge_claim_at = t;
        if self.workers.len() >= 1024 && !self.workers.contains_key(id) {
            return Err(Code::TOO_MANY_REQUESTS);
        }
        if self.workers.get(id).is_some_and(|w| w.active.is_some()) {
            return Err(Code::CONFLICT);
        }
        let fam = worker_family_key(id);
        let pos = self
            .pending
            .iter()
            .position(|j| !j.failed_workers.iter().any(|f| f == fam))
            .or_else(|| {
                // Allow retry on the same worker only after a short grace window
                // so a broken worker cannot burn all 3 attempts instantaneously.
                self.pending
                    .iter()
                    .position(|j| t.saturating_sub(j.created) >= 10)
            });
        let Some(idx) = pos else {
            return Ok(None);
        };
        let job = self.pending.remove(idx).unwrap();
        let mut assignment = job.assign(id);
        assignment.claimed = true;
        let out = BridgeClaimedJob {
            request: assignment.job.request.clone(),
            lease: assignment.lease.clone(),
            source: assignment.job.draft.source.clone(),
            signatures: assignment.job.draft.signatures.clone(),
            allow_sorry: assignment.job.draft.allow_sorry,
        };
        let w = self.workers.entry(id.to_owned()).or_default();
        w.last_seen = t;
        w.ready = true;
        w.active = Some(assignment);
        Ok(Some(out))
    }
    fn pool_summary(&mut self) -> Value {
        self.reap();
        let cutoff = now().saturating_sub(120);
        let mut workers = Vec::new();
        let mut ready_workers = 0usize;
        let mut busy_workers = 0usize;
        for (id, w) in &self.workers {
            if id.starts_with("legacy-") {
                continue;
            }
            if w.active.is_none() && w.last_seen < cutoff {
                continue;
            }
            let busy = w.ready && w.active.is_some();
            if w.ready {
                ready_workers += 1;
            }
            if busy {
                busy_workers += 1;
            }
            let short_id: String = id.chars().take(12).collect();
            let status = if w.ready { "ONLINE" } else { "PROBING" };
            workers.push(json!({
                "worker_id": format!("draft-{short_id}"),
                "member_id": w.member_id,
                "status": status,
                "ready": w.ready,
                "busy": busy,
                "trusted": false,
                "active_jobs": u64::from(busy),
                "max_concurrency": 1,
                "jobs_completed": w.jobs_completed,
                "jobs_failed": w.jobs_failed,
                "last_seen": w.last_seen,
            }));
        }
        workers.sort_by(|a, b| a["worker_id"].as_str().cmp(&b["worker_id"].as_str()));
        json!({
            "online_workers": ready_workers,
            "total_workers": workers.len(),
            "ready_workers": ready_workers,
            "busy_workers": busy_workers,
            "busy_slots": busy_workers,
            "total_slots": ready_workers,
            "queued_jobs": self.pending.len(),
            "workers": workers,
        })
    }
}
async fn enroll(State(s): State<App>, h: HeaderMap) -> Result<Json<Value>, Code> {
    let (id, member_id) = s.worker(&h).await?;
    let mut pool = s.pool.lock().unwrap();
    if let (Some(member), Some(w)) = (member_id, pool.workers.get_mut(&id)) {
        w.member_id = Some(member);
    }
    let ready = pool
        .workers
        .get(&id)
        .is_some_and(|w| w.ready && now().saturating_sub(w.last_seen) < 120);
    Ok(Json(json!({"worker_id":id,"ready":ready})))
}
fn plan_capabilities(h: &HeaderMap) -> (bool, bool) {
    let mut allow_sorry = false;
    let mut client_memory_mb = false;
    for val in h.get_all("x-pm-draft-capabilities").iter() {
        if let Ok(s) = val.to_str() {
            for cap in s.split(',').map(str::trim) {
                if cap == "allow-sorry" {
                    allow_sorry = true;
                } else if cap == "client-memory-mb" {
                    client_memory_mb = true;
                }
            }
        }
    }
    (allow_sorry, client_memory_mb)
}
async fn plan(State(s): State<App>, h: HeaderMap) -> Result<Response, Code> {
    let (id, member_id) = s.worker(&h).await?;
    let (supports_allow_sorry, client_sets_memory_mb) = plan_capabilities(&h);
    s.pool
        .lock()
        .unwrap()
        .plan(&id, member_id, supports_allow_sorry, client_sets_memory_mb)
}
async fn claim(State(s): State<App>, h: HeaderMap) -> Result<Json<Value>, Code> {
    let (id, _) = s.worker(&h).await?;
    let mut pool = s.pool.lock().unwrap();
    let reply = {
        let a = pool.active(&id)?;
        if a.claimed {
            return Err(Code::CONFLICT);
        }
        a.claimed = true;
        json!({"request":a.job.request,"lease":a.lease})
    };
    if let Some(w) = pool.workers.get_mut(&id) {
        w.last_seen = now();
    }
    Ok(Json(reply))
}
async fn renew(
    State(s): State<App>,
    h: HeaderMap,
    Json(input): Json<Value>,
) -> Result<Json<ExecutionLease>, Code> {
    let (id, _) = s.worker(&h).await?;
    let mut pool = s.pool.lock().unwrap();
    let lease = {
        let a = pool.active(&id)?;
        if !a.claimed
            || input["request_id"] != a.lease.request_id
            || input["lease_id"] != a.lease.lease_id
        {
            return Err(Code::CONFLICT);
        }
        a.lease.expires_at = now() + 120;
        a.lease.clone()
    };
    if let Some(w) = pool.workers.get_mut(&id) {
        w.last_seen = now();
    }
    Ok(Json(lease))
}
async fn complete(
    State(s): State<App>,
    h: HeaderMap,
    Json(r): Json<Receipt>,
) -> Result<Code, Code> {
    let (id, _) = s.worker(&h).await?;
    s.pool.lock().unwrap().complete(&id, r)
}
async fn submit_job(
    State(s): State<App>,
    h: HeaderMap,
    Json(d): Json<Draft>,
) -> Result<Json<Value>, Code> {
    s.operator(&h)?;
    if d.signatures.is_empty() || d.signatures.len() > 128 || d.source.is_empty() {
        return Err(Code::BAD_REQUEST);
    }
    let mut pool = s.pool.lock().unwrap();
    pool.reap();
    if pool.pending.len() + pool.results.len() + pool.workers.len() >= 2048 {
        return Err(Code::TOO_MANY_REQUESTS);
    }
    let job = Job::new(d, false);
    let reply = json!({"request_id":job.request.request_id});
    pool.pending.push_back(job);
    Ok(Json(reply))
}
async fn status(
    State(s): State<App>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, Code> {
    s.operator(&h)?;
    let mut pool = s.pool.lock().unwrap();
    pool.reap();
    if let Some(res) = pool.results.get(&id) {
        return Ok(Json(json!({
            "request_id": id,
            "outcome": res.outcome,
            "failure_class": res.failure_class,
            "detail": res.detail,
            "trusted": false,
        })));
    }
    if pool.pending.iter().any(|j| j.request.request_id == id)
        || pool
            .workers
            .values()
            .any(|w| w.active.as_ref().is_some_and(|a| a.lease.request_id == id))
    {
        return Ok(Json(json!({"request_id":id,"pending":true})));
    }
    Err(Code::NOT_FOUND)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BridgeClaimInput {
    worker_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BridgeRenewInput {
    worker_id: String,
    request_id: String,
    lease_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BridgeCompleteInput {
    worker_id: String,
    receipt: Receipt,
}
async fn pool_summary(State(s): State<App>, h: HeaderMap) -> Result<Json<Value>, Code> {
    s.operator(&h)?;
    Ok(Json(s.pool.lock().unwrap().pool_summary()))
}
async fn bridge_claim(
    State(s): State<App>,
    h: HeaderMap,
    Json(input): Json<BridgeClaimInput>,
) -> Result<Response, Code> {
    s.operator(&h)?;
    if input.worker_id.is_empty() || input.worker_id.len() > 128 {
        return Err(Code::BAD_REQUEST);
    }
    let Some(claimed) = s.pool.lock().unwrap().bridge_claim(&input.worker_id)? else {
        return Ok(Code::NO_CONTENT.into_response());
    };
    Ok(Json(json!({
        "request": claimed.request,
        "lease": claimed.lease,
        "source": claimed.source,
        "signatures": claimed.signatures,
        "allowed_imports": ["Mathlib"],
        "allow_sorry": claimed.allow_sorry,
    }))
    .into_response())
}
async fn bridge_renew(
    State(s): State<App>,
    h: HeaderMap,
    Json(input): Json<BridgeRenewInput>,
) -> Result<Json<ExecutionLease>, Code> {
    s.operator(&h)?;
    let mut pool = s.pool.lock().unwrap();
    let a = pool.active(&input.worker_id)?;
    if !a.claimed || input.request_id != a.lease.request_id || input.lease_id != a.lease.lease_id {
        return Err(Code::CONFLICT);
    }
    a.lease.expires_at = now() + 120;
    Ok(Json(a.lease.clone()))
}
async fn bridge_complete(
    State(s): State<App>,
    h: HeaderMap,
    Json(input): Json<BridgeCompleteInput>,
) -> Result<Code, Code> {
    s.operator(&h)?;
    s.pool
        .lock()
        .unwrap()
        .complete(&input.worker_id, input.receipt)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let submit = env::var("PM_DRAFT_SUBMIT_TOKEN")?;
    if submit.len() < 32 || submit.starts_with("pmt_") {
        return Err("invalid draft submit token".into());
    }
    let server = Server {
        http: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(6))
            .build()?,
        host_port: env::var("PM_DRAFT_HOST_PORT")
            .unwrap_or_else(|_| "8788".into())
            .parse()?,
        submit,
        pool: Mutex::default(),
    };
    let router = build_router(Arc::new(server));
    let socket = tokio::net::TcpListener::bind("127.0.0.1:8792").await?;
    axum::serve(socket, router).await?;
    Ok(())
}

fn build_router(server: App) -> Router {
    Router::new()
        .route("/v1/draft/enroll", post(enroll))
        .route("/v1/draft/plan", post(plan))
        .route("/v1/claim", post(claim))
        .route("/v1/renew", post(renew))
        .route("/v1/complete", post(complete))
        .route("/internal/drafts", post(submit_job))
        .route("/internal/drafts/{id}", get(status))
        .route("/internal/pool/summary", get(pool_summary))
        .route("/internal/stats", get(pool_summary))
        .route("/internal/bridge/claim", post(bridge_claim))
        .route("/internal/bridge/renew", post(bridge_renew))
        .route("/internal/bridge/complete", post(bridge_complete))
        .layer(DefaultBodyLimit::max(128 * 1024))
        .with_state(server)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request as HttpRequest};
    use tower::ServiceExt;

    fn receipt(a: &Assignment) -> Receipt {
        Receipt::from_request_and_lease(&a.job.request, &a.lease, Outcome::Passed, None, true, None)
    }
    #[test]
    fn probe_first_then_draft_only_and_fenced() {
        let mut p = Pool::default();
        let mut job = Job::probe();
        job.probe = false;
        let id = job.request.request_id.clone();
        p.pending.push_back(job);
        assert_eq!(
            p.plan("a", Some("alice".into()), false, false)
                .unwrap()
                .status(),
            Code::OK
        );
        let a = p.active("a").unwrap();
        assert!(a.job.probe);
        let r = receipt(a);
        assert!(p.complete("a", r.clone()).is_err());
        p.active("a").unwrap().claimed = true;
        assert!(p.complete("b", r.clone()).is_err());
        let mut invalid = r.clone();
        invalid.epoch += 1;
        assert!(p.complete("a", invalid).is_err());
        p.complete("a", r.clone()).unwrap();
        assert!(p.complete("a", r).is_err());
        assert_eq!(p.plan("a", None, false, false).unwrap().status(), Code::OK);
        let a = p.active("a").unwrap();
        assert_eq!(a.job.request.request_id, id);
        a.claimed = true;
        let r = receipt(a);
        p.complete("a", r).unwrap();
        assert_eq!(p.results[&id].outcome, Outcome::Passed);
        let summary = p.pool_summary();
        assert_eq!(summary["workers"][0]["member_id"], "alice");
        assert_eq!(summary["workers"][0]["jobs_completed"], 1);
        assert_eq!(summary["workers"][0]["status"], "ONLINE");
        assert_eq!(
            p.plan("a", None, false, false).unwrap().status(),
            Code::NO_CONTENT
        );
    }
    #[test]
    fn failed_probe_never_unlocks_work() {
        let mut p = Pool::default();
        assert_eq!(p.plan("a", None, false, false).unwrap().status(), Code::OK);
        let a = p.active("a").unwrap();
        a.claimed = true;
        let mut r = receipt(a);
        r.outcome = Outcome::Failed;
        r.failure_class = Some(pm_verifier_contract::protocol::FailureClass::ProofRejected);
        assert_eq!(p.complete("a", r), Err(Code::UNPROCESSABLE_ENTITY));
        assert!(!p.workers["a"].ready);
        assert!(!p.workers["a"].send_memory_mb);
        assert!(p.results.is_empty());

        // A participant-v3.1.0+ worker reports InfraFault when `memory_mb` is omitted
        // on a Mathlib plan, which unlocks `send_memory_mb = true` for its next probe.
        assert_eq!(
            p.plan("v31-worker", None, false, false).unwrap().status(),
            Code::OK
        );
        let a2 = p.active("v31-worker").unwrap();
        a2.claimed = true;
        let r2 = Receipt::from_request_and_lease(
            &a2.job.request,
            &a2.lease,
            Outcome::InfraFault,
            Some(FailureClass::Environment),
            false,
            None,
        );
        assert_eq!(
            p.complete("v31-worker", r2),
            Err(Code::UNPROCESSABLE_ENTITY)
        );
        assert!(p.workers["v31-worker"].send_memory_mb);
        let resp = p.plan("v31-worker", None, false, false).unwrap();
        assert_eq!(resp.status(), Code::OK);

        // A worker advertising `client-memory-mb` injects memory_mb locally; even after
        // a transient InfraFault probe the server MUST NOT inject memory_mb (which would
        // cause a serde duplicate-field failure when combined with the local prefix).
        assert_eq!(
            p.plan("v4-worker", None, false, true).unwrap().status(),
            Code::OK
        );
        let a3 = p.active("v4-worker").unwrap();
        a3.claimed = true;
        let r3 = Receipt::from_request_and_lease(
            &a3.job.request,
            &a3.lease,
            Outcome::InfraFault,
            Some(FailureClass::Timeout),
            false,
            None,
        );
        assert_eq!(p.complete("v4-worker", r3), Err(Code::UNPROCESSABLE_ENTITY));
        assert!(p.workers["v4-worker"].client_sets_memory_mb);
        assert!(!p.workers["v4-worker"].send_memory_mb);
        let resp3 = p.plan("v4-worker", None, false, true).unwrap();
        assert_eq!(resp3.status(), Code::OK);
        // Downgrading the same PAT back to an older client without `client-memory-mb`
        // must clear `client_sets_memory_mb` so lazy memory negotiation can engage.
        let a4 = p.active("v4-worker").unwrap();
        a4.claimed = true;
        let r4 = Receipt::from_request_and_lease(
            &a4.job.request,
            &a4.lease,
            Outcome::InfraFault,
            Some(FailureClass::Environment),
            false,
            None,
        );
        assert_eq!(p.complete("v4-worker", r4), Err(Code::UNPROCESSABLE_ENTITY));
        let resp4 = p.plan("v4-worker", None, false, false).unwrap();
        assert_eq!(resp4.status(), Code::OK);
        assert!(!p.workers["v4-worker"].client_sets_memory_mb);
    }

    #[test]
    fn pool_summary_does_not_count_probing_worker_as_online_or_busy() {
        let mut p = Pool::default();
        assert_eq!(
            p.plan("probe-only-1234", Some("alice".into()), false, true)
                .unwrap()
                .status(),
            Code::OK
        );
        let probing = p.pool_summary();
        assert_eq!(probing["total_workers"], 1);
        assert_eq!(probing["online_workers"], 0);
        assert_eq!(probing["ready_workers"], 0);
        assert_eq!(probing["busy_workers"], 0);
        assert_eq!(probing["busy_slots"], 0);
        assert_eq!(probing["total_slots"], 0);
        assert_eq!(probing["workers"][0]["status"], "PROBING");
        assert_eq!(probing["workers"][0]["busy"], false);
        assert_eq!(probing["workers"][0]["active_jobs"], 0);
    }
    #[tokio::test]
    async fn client_memory_mb_capability_omits_memory_mb_in_plan_body() {
        let mut h = HeaderMap::new();
        h.insert(
            "x-pm-draft-capabilities",
            "allow-sorry, client-memory-mb".parse().unwrap(),
        );
        assert_eq!(plan_capabilities(&h), (true, true));
        let mut p = Pool::default();
        let resp = p.plan("v4-body", None, false, true).unwrap();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(body.get("memory_mb").is_none());
    }
    #[test]
    fn bridge_claim_complete_and_pool_summary_exclude_legacy_from_native_count() {
        let mut p = Pool::default();
        let job = Job::new(
            Draft {
                source: "theorem t : True := by sorry\n".into(),
                signatures: vec!["theorem t : True".into()],
                allow_sorry: true,
            },
            false,
        );
        let id = job.request.request_id.clone();
        p.pending.push_back(job);
        // Native worker registered via probe first
        assert_eq!(
            p.plan("deadbeef12345678", Some("volunteer".into()), false, false)
                .unwrap()
                .status(),
            Code::OK
        );
        let a = p.active("deadbeef12345678").unwrap();
        a.claimed = true;
        let pr = receipt(a);
        p.complete("deadbeef12345678", pr).unwrap();
        // Legacy native participant-v3.1 worker MUST NOT claim an allow_sorry draft containing sorry
        assert_eq!(
            p.plan("deadbeef12345678", None, false, false)
                .unwrap()
                .status(),
            Code::NO_CONTENT
        );
        let summary_before = p.pool_summary();
        assert_eq!(summary_before["online_workers"], 1);
        assert_eq!(summary_before["queued_jobs"], 1);
        assert_eq!(summary_before["workers"][0]["member_id"], "volunteer");
        // Legacy bridge claims the pending allow_sorry draft directly and returns detail
        let claimed = p.bridge_claim("legacy-abc-11111111").unwrap().unwrap();
        assert_eq!(claimed.request.request_id, id);
        assert!(claimed.allow_sorry);
        assert!(!claimed.source.is_empty() && !claimed.signatures.is_empty());
        let summary_during = p.pool_summary();
        assert_eq!(summary_during["online_workers"], 1);
        assert_eq!(summary_during["queued_jobs"], 0);
        let r = Receipt::from_request_and_lease(
            &claimed.request,
            &claimed.lease,
            Outcome::Failed,
            Some(FailureClass::ProofRejected),
            true,
            Some("unknown identifier 'foo'".into()),
        );
        assert_eq!(p.complete("legacy-abc-11111111", r), Ok(Code::NO_CONTENT));
        assert_eq!(p.results[&id].outcome, Outcome::Failed);
        assert_eq!(
            p.results[&id].detail.as_deref(),
            Some("unknown identifier 'foo'")
        );
        assert!(!p.workers.contains_key("legacy-abc-11111111"));
    }

    #[tokio::test]
    async fn pool_summary_and_stats_require_operator_token() {
        let app = Arc::new(Server {
            http: reqwest::Client::new(),
            host_port: 1,
            submit: "operator-secret-token-0123456789abcdef".into(),
            pool: Mutex::default(),
        });
        let router = build_router(app);
        for path in ["/internal/pool/summary", "/internal/stats"] {
            let unauth = router
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(unauth.status(), Code::UNAUTHORIZED);
            let wrong = router
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri(path)
                        .header("authorization", "Bearer wrong-token")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(wrong.status(), Code::FORBIDDEN);
            let ok = router
                .clone()
                .oneshot(
                    HttpRequest::builder()
                        .uri(path)
                        .header(
                            "authorization",
                            "Bearer operator-secret-token-0123456789abcdef",
                        )
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(ok.status(), Code::OK);
        }
    }
}
