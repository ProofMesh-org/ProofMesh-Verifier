//! Compatibility bridge translating retired legacy `/api/verifiers/*` worker
//! traffic onto the independent `ProofMesh-Verifier` services:
//! - Trusted callers (`trusted_verifier` / `admin`) bridge to `pm-verifier-server`
//!   (`:8791`) so signed `pm-verifier-v1` receipts are issued cleanly.
//! - Volunteer callers (`draft_verifier` / `verifier`) bridge strictly to
//!   `pm-draft-server` (`:8792`) and can NEVER reach the trusted queue.
//! - Exposes loopback `GET /internal/pool/summary` combining legacy workers and
//!   native `pm-draft-server` workers for `pm-host`'s live dashboard.
use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode as Code},
    routing::{get, post},
    Json, Router,
};
use pm_verifier_contract::protocol::{
    ExecutionLease, FailureClass, Outcome, Receipt, Request, MAX_DETAIL_LEN,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    env,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

const DEFAULT_BIND: &str = "127.0.0.1:8793";
const DEFAULT_HOST_URL: &str = "http://127.0.0.1:8788";
const DEFAULT_TARGET_TAG: &str = "participant-v3.1.0";
const WORKER_STALE_SECS: u64 = 180;
const MAX_WORKERS: usize = 2048;
const MAX_ACTIVE_JOBS: usize = 2048;
const MAX_CLAIM_WAIT_SECS: f64 = 25.0;
const CLAIM_POLL_INTERVAL: Duration = Duration::from_millis(500);
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

type App = Arc<BridgeServer>;

#[derive(Clone)]
struct TrustedUpstream {
    url: String,
    worker_token: String,
}

#[derive(Clone)]
struct DraftUpstream {
    url: String,
    submit_token: String,
}

struct BridgeServer {
    http: reqwest::Client,
    host_url: String,
    target_tag: String,
    summary_token: Option<String>,
    trusted: Option<TrustedUpstream>,
    draft: Option<DraftUpstream>,
    state: Mutex<BridgeState>,
}

#[derive(Default)]
struct BridgeState {
    workers: HashMap<(String, String), LegacyWorker>,
    active_jobs: HashMap<String, ActiveBridgeJob>,
}

#[derive(Clone)]
struct LegacyWorker {
    worker_id: String,
    member_id: String,
    trusted: bool,
    worker_version: String,
    max_concurrency: i32,
    active_jobs: i32,
    last_heartbeat_at: u64,
    selfcheck_id: Option<String>,
    participant_shared_drafts: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobTarget {
    Trusted,
    Draft,
}

#[derive(Clone)]
struct ActiveBridgeJob {
    target: JobTarget,
    member_id: String,
    worker_id: String,
    draft_worker_key: String,
    lease_epoch: i32,
    request: Request,
    lease: ExecutionLease,
}

#[derive(Debug, Clone)]
struct CallerAuth {
    member_id: String,
    host_version: String,
    trusted: bool,
}

#[derive(Deserialize)]
struct TrustedClaimReply {
    request: Request,
    lease: ExecutionLease,
}

#[derive(Deserialize)]
struct LeanPayloadReply {
    request: Request,
    source: String,
    signatures: Vec<String>,
    #[serde(default)]
    allowed_imports: BTreeSet<String>,
    #[serde(default)]
    target_module: Option<String>,
}

#[derive(Deserialize)]
struct DraftBridgeClaimReply {
    request: Request,
    lease: ExecutionLease,
    source: String,
    signatures: Vec<String>,
    #[serde(default)]
    allowed_imports: Vec<String>,
    #[serde(default)]
    allow_sorry: bool,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn now_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

fn random_job_id() -> String {
    let mut buf = [0u8; 16];
    getrandom::getrandom(&mut buf).expect("OS randomness unavailable");
    format!("vj_{}", hex::encode(buf))
}

fn legacy_draft_worker_key(member_id: &str, worker_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(member_id.as_bytes());
    hasher.update(b":");
    hasher.update(worker_id.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("legacy-{}", &digest[..24])
}

fn bearer(headers: &HeaderMap) -> Result<&str, Code> {
    let mut values = headers.get_all("authorization").iter();
    let value = values
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .filter(|tok| !tok.is_empty())
        .ok_or(Code::UNAUTHORIZED)?;
    if values.next().is_some() {
        return Err(Code::UNAUTHORIZED);
    }
    Ok(value)
}

fn parse_health_auth(health: &Value) -> Result<CallerAuth, Code> {
    if health.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(Code::UNAUTHORIZED);
    }
    let member_id = health
        .get("member_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(Code::FORBIDDEN)?
        .to_string();
    let host_version = health
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("3.4.0")
        .to_string();

    let mut roles: Vec<String> = Vec::new();
    if let Some(arr) = health.get("roles").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                roles.push(s.to_ascii_lowercase());
            }
        }
    }
    if let Some(role) = health.get("role").and_then(Value::as_str) {
        let lower = role.to_ascii_lowercase();
        if !roles.contains(&lower) {
            roles.push(lower);
        }
    }

    let trusted = roles
        .iter()
        .any(|r| r == "trusted_verifier" || r == "admin");
    let draft = roles
        .iter()
        .any(|r| r == "draft_verifier" || r == "verifier");
    if !trusted && !draft {
        return Err(Code::FORBIDDEN);
    }
    Ok(CallerAuth {
        member_id,
        host_version,
        trusted,
    })
}

fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_owned()
}

fn extract_legacy_detail(result: &Map<String, Value>) -> Option<String> {
    let diag = result
        .get("diagnostic")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let errors = result
        .get("errors")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .filter(|s| !s.is_empty());
    let digest = result
        .get("lean_error_digest")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    diag.or(errors)
        .or(digest)
        .map(|s| truncate_utf8_bytes(&s, MAX_DETAIL_LEN))
}
fn classify_legacy_result(
    result: &Map<String, Value>,
) -> Result<(Outcome, Option<FailureClass>, Option<String>), Code> {
    let ok = result
        .get("ok")
        .and_then(Value::as_bool)
        .ok_or(Code::BAD_REQUEST)?;
    let guard_ok = result
        .get("guard_ok")
        .and_then(Value::as_bool)
        .unwrap_or(ok);
    let compiler_checked = result
        .get("compiler_checked")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let exec_class = result
        .get("execution_class")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_uppercase();
    let oom_kill = result
        .get("compile_cgroup_oom_kill")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let detail = extract_legacy_detail(result);

    if ok && guard_ok && compiler_checked {
        return Ok((Outcome::Passed, None, None));
    }
    if oom_kill || exec_class == "RESOURCE_LIMIT" {
        return Ok((
            Outcome::InfraFault,
            Some(FailureClass::ResourceLimit),
            detail,
        ));
    }
    if exec_class == "TIMEOUT"
        || detail
            .as_deref()
            .is_some_and(|d| d.to_ascii_lowercase().contains("timed out"))
    {
        return Ok((Outcome::InfraFault, Some(FailureClass::Timeout), detail));
    }
    if exec_class == "ENV_FAULT" || exec_class == "TRANSPORT" || (!compiler_checked && guard_ok) {
        return Ok((Outcome::InfraFault, Some(FailureClass::Environment), detail));
    }
    Ok((Outcome::Failed, Some(FailureClass::ProofRejected), detail))
}

struct WireJobSpec<'a> {
    job_id: &'a str,
    worker_id: &'a str,
    lease: &'a ExecutionLease,
    source: &'a str,
    signatures: &'a [String],
    allowed_imports: &'a [String],
    target_module: Option<&'a str>,
    allow_sorry: bool,
}

fn job_wire_json(spec: &WireJobSpec<'_>) -> Value {
    let now = now_f64();
    let expires = spec.lease.expires_at as f64;
    let imports: Vec<String> = if spec.allowed_imports.is_empty() {
        vec!["Init".into(), "Mathlib".into()]
    } else {
        spec.allowed_imports.to_vec()
    };
    json!({
        "job_id": spec.job_id,
        "kind": "L1",
        "backend": "lean",
        "job_class": "SHORT",
        "memory_tier": "8g",
        "source": spec.source,
        "expected_signature": spec.signatures.join("\n"),
        "allow_sorry": spec.allow_sorry,
        "target_module": spec.target_module,
        "allowed_imports": imports,
        "required_imports": [],
        "required_modules": [],
        "overlay_modules": [],
        "overlay_profile": Value::Null,
        "audit_target": Value::Null,
        "worker_id": spec.worker_id,
        "lease_epoch": spec.lease.epoch as i32,
        "lease_expires_at": expires,
        "lease_ttl": (expires - now).max(1.0),
    })
}

impl BridgeState {
    fn reap(&mut self, now: u64) {
        self.workers
            .retain(|_, w| now.saturating_sub(w.last_heartbeat_at) <= WORKER_STALE_SECS);
        self.active_jobs
            .retain(|_, j| j.lease.expires_at.saturating_add(60) > now);
    }
}

impl BridgeServer {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<CallerAuth, Code> {
        let token = bearer(headers)?;
        let resp = self
            .http
            .get(format!("{}/api/health", self.host_url))
            .bearer_auth(token)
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
        let body: Value = resp.json().await.map_err(|_| Code::BAD_GATEWAY)?;
        parse_health_auth(&body)
    }

    fn verify_summary_auth(&self, headers: &HeaderMap) -> Result<(), Code> {
        let Some(expected) = &self.summary_token else {
            return Ok(());
        };
        let got = bearer(headers)?;
        if bool::from(got.as_bytes().ct_eq(expected.as_bytes())) {
            Ok(())
        } else {
            Err(Code::FORBIDDEN)
        }
    }

    async fn claim_trusted_once(
        &self,
        upstream: &TrustedUpstream,
    ) -> Result<Option<(Request, ExecutionLease, LeanPayloadReply)>, Code> {
        let claim_resp = self
            .http
            .post(format!("{}/v1/claim", upstream.url))
            .bearer_auth(&upstream.worker_token)
            .send()
            .await
            .map_err(|_| Code::BAD_GATEWAY)?;
        if !claim_resp.status().is_success() {
            return Ok(None);
        }
        let claim_val: Value = claim_resp.json().await.map_err(|_| Code::BAD_GATEWAY)?;
        if claim_val.is_null() {
            return Ok(None);
        }
        let claimed: TrustedClaimReply =
            serde_json::from_value(claim_val).map_err(|_| Code::BAD_GATEWAY)?;

        let payload_resp = self
            .http
            .post(format!("{}/v1/payload", upstream.url))
            .bearer_auth(&upstream.worker_token)
            .json(&json!({
                "request_id": claimed.request.request_id,
                "lease_id": claimed.lease.lease_id,
            }))
            .send()
            .await
            .map_err(|_| Code::BAD_GATEWAY)?;
        if !payload_resp.status().is_success() {
            return Ok(None);
        }
        let payload: LeanPayloadReply = payload_resp.json().await.map_err(|_| Code::BAD_GATEWAY)?;
        if payload.request != claimed.request {
            return Err(Code::BAD_GATEWAY);
        }
        Ok(Some((claimed.request, claimed.lease, payload)))
    }

    async fn claim_draft_once(
        &self,
        upstream: &DraftUpstream,
        draft_worker_key: &str,
    ) -> Result<Option<DraftBridgeClaimReply>, Code> {
        let resp = self
            .http
            .post(format!("{}/internal/bridge/claim", upstream.url))
            .bearer_auth(&upstream.submit_token)
            .json(&json!({ "worker_id": draft_worker_key }))
            .send()
            .await
            .map_err(|_| Code::BAD_GATEWAY)?;
        if resp.status() == Code::NO_CONTENT || resp.status() == Code::CONFLICT {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Ok(None);
        }
        let claimed: DraftBridgeClaimReply = resp.json().await.map_err(|_| Code::BAD_GATEWAY)?;
        Ok(Some(claimed))
    }
}

async fn healthz() -> Json<Value> {
    Json(json!({ "ok": true }))
}

async fn legacy_heartbeat(
    State(s): State<App>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, Code> {
    let caller = s.authenticate(&headers).await?;
    let map = body.as_object().ok_or(Code::BAD_REQUEST)?;
    let worker_id = map
        .get("worker_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 128)
        .ok_or(Code::BAD_REQUEST)?
        .to_string();
    let worker_version = map
        .get("worker_version")
        .and_then(Value::as_str)
        .unwrap_or("legacy")
        .to_string();
    let max_concurrency = map
        .get("max_concurrency")
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .clamp(1, 64) as i32;
    let active_jobs = map
        .get("active_jobs")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .clamp(0, 64) as i32;

    let caps = map.get("capabilities").and_then(Value::as_object);
    let shared_drafts = caps
        .and_then(|c| c.get("participant_shared_drafts"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let inventory_batch = caps
        .and_then(|c| c.get("inventory_batch"))
        .and_then(Value::as_object)
        .and_then(|b| b.get("id"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let incoming_selfcheck_id = caps
        .and_then(|c| c.get("selfcheck"))
        .and_then(Value::as_object)
        .and_then(|sc| sc.get("result"))
        .and_then(Value::as_object)
        .and_then(|res| {
            let id = res.get("id").and_then(Value::as_str)?;
            let l1_ok = res
                .get("checks")
                .and_then(Value::as_object)
                .and_then(|ch| ch.get("L1"))
                .and_then(Value::as_object)
                .and_then(|l1| l1.get("ok"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            (l1_ok && !id.is_empty()).then(|| id.to_string())
        });

    let now = now_secs();
    let confirmed_id = {
        let mut st = s.state.lock().unwrap();
        st.reap(now);
        let key = (caller.member_id.clone(), worker_id.clone());
        if st.workers.len() >= MAX_WORKERS && !st.workers.contains_key(&key) {
            return Err(Code::TOO_MANY_REQUESTS);
        }
        let prev_selfcheck = st.workers.get(&key).and_then(|w| w.selfcheck_id.clone());
        let effective_selfcheck = incoming_selfcheck_id.clone().or(prev_selfcheck);
        st.workers.insert(
            key,
            LegacyWorker {
                worker_id: worker_id.clone(),
                member_id: caller.member_id.clone(),
                trusted: caller.trusted,
                worker_version,
                max_concurrency,
                active_jobs,
                last_heartbeat_at: now,
                selfcheck_id: effective_selfcheck.clone(),
                participant_shared_drafts: shared_drafts,
            },
        );
        effective_selfcheck
    };

    let mut reply = json!({
        "ok": true,
        "worker_id": worker_id,
        "server_time": now_f64(),
        "host_version": caller.host_version,
        "update_available": false,
        "target_tag": s.target_tag,
        "health_status": "HEALTHY",
        "protocol_version": 1,
        "effective_kinds": ["L1", "L1_MATHLIB"],
        "selfcheck_generation": 1,
    });
    let obj = reply.as_object_mut().unwrap();
    if shared_drafts {
        obj.insert("participant_shared_drafts".into(), json!(true));
    }
    if let Some(id) = incoming_selfcheck_id {
        obj.insert("selfcheck_accepted".into(), json!(id));
    }
    if let Some(id) = confirmed_id {
        obj.insert("selfcheck_confirmed".into(), json!(id));
    }
    if let Some(batch) = inventory_batch {
        obj.insert("inventory_batch".into(), json!(batch));
    }
    Ok(Json(reply))
}

async fn legacy_claim_job(
    State(s): State<App>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, Code> {
    let caller = s.authenticate(&headers).await?;
    let map = body.as_object().ok_or(Code::BAD_REQUEST)?;
    let worker_id = map
        .get("worker_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 128)
        .ok_or(Code::BAD_REQUEST)?
        .to_string();
    let wait_secs = map
        .get("wait_seconds")
        .and_then(Value::as_f64)
        .filter(|w| w.is_finite() && *w >= 0.0)
        .unwrap_or(0.0)
        .min(MAX_CLAIM_WAIT_SECS);
    let draft_worker_key = legacy_draft_worker_key(&caller.member_id, &worker_id);

    let deadline = tokio::time::Instant::now() + Duration::from_secs_f64(wait_secs);
    loop {
        // 1) Trusted callers claim from trusted pm-verifier-server (:8791) first.
        if caller.trusted {
            if let Some(trusted_up) = &s.trusted {
                if let Some((request, lease, payload)) = s.claim_trusted_once(trusted_up).await? {
                    let job_id = random_job_id();
                    let imports: Vec<String> = payload.allowed_imports.into_iter().collect();
                    let wire = job_wire_json(&WireJobSpec {
                        job_id: &job_id,
                        worker_id: &worker_id,
                        lease: &lease,
                        source: &payload.source,
                        signatures: &payload.signatures,
                        allowed_imports: &imports,
                        target_module: payload.target_module.as_deref(),
                        allow_sorry: false,
                    });
                    let mut st = s.state.lock().unwrap();
                    let now = now_secs();
                    st.reap(now);
                    if st.active_jobs.len() < MAX_ACTIVE_JOBS {
                        st.active_jobs.insert(
                            job_id,
                            ActiveBridgeJob {
                                target: JobTarget::Trusted,
                                member_id: caller.member_id,
                                worker_id,
                                draft_worker_key,
                                lease_epoch: lease.epoch as i32,
                                request,
                                lease,
                            },
                        );
                    }
                    return Ok(Json(json!({ "job": wire })));
                }
            }
        }

        // 2) Draft callers (and idle trusted callers) claim from pm-draft-server (:8792).
        if let Some(draft_up) = &s.draft {
            let job_id = random_job_id();
            let draft_slot_key = format!("{draft_worker_key}-{}", &job_id[3..11]);
            if let Some(claimed) = s.claim_draft_once(draft_up, &draft_slot_key).await? {
                let wire = job_wire_json(&WireJobSpec {
                    job_id: &job_id,
                    worker_id: &worker_id,
                    lease: &claimed.lease,
                    source: &claimed.source,
                    signatures: &claimed.signatures,
                    allowed_imports: &claimed.allowed_imports,
                    target_module: None,
                    allow_sorry: claimed.allow_sorry,
                });
                let mut st = s.state.lock().unwrap();
                let now = now_secs();
                st.reap(now);
                if st.active_jobs.len() < MAX_ACTIVE_JOBS {
                    st.active_jobs.insert(
                        job_id,
                        ActiveBridgeJob {
                            target: JobTarget::Draft,
                            member_id: caller.member_id,
                            worker_id,
                            draft_worker_key: draft_slot_key,
                            lease_epoch: claimed.lease.epoch as i32,
                            request: claimed.request,
                            lease: claimed.lease,
                        },
                    );
                }
                return Ok(Json(json!({ "job": wire })));
            }
        }

        let now_inst = tokio::time::Instant::now();
        if now_inst >= deadline {
            return Ok(Json(json!({ "job": Value::Null })));
        }
        let sleep_for = (deadline - now_inst).min(CLAIM_POLL_INTERVAL);
        tokio::time::sleep(sleep_for).await;
    }
}

async fn legacy_job_heartbeat(
    State(s): State<App>,
    Path(job_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, Code> {
    let caller = s.authenticate(&headers).await?;
    let map = body.as_object().ok_or(Code::BAD_REQUEST)?;
    let worker_id = map
        .get("worker_id")
        .and_then(Value::as_str)
        .ok_or(Code::BAD_REQUEST)?;
    let lease_epoch = map
        .get("lease_epoch")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .ok_or(Code::BAD_REQUEST)?;

    let job = {
        let st = s.state.lock().unwrap();
        let entry = st.active_jobs.get(&job_id).ok_or(Code::CONFLICT)?;
        if entry.member_id != caller.member_id
            || entry.worker_id != worker_id
            || entry.lease_epoch != lease_epoch
        {
            return Err(Code::CONFLICT);
        }
        entry.clone()
    };

    let renewed: ExecutionLease = match job.target {
        JobTarget::Trusted => {
            let up = s.trusted.as_ref().ok_or(Code::SERVICE_UNAVAILABLE)?;
            let resp = s
                .http
                .post(format!("{}/v1/renew", up.url))
                .bearer_auth(&up.worker_token)
                .json(&json!({
                    "request_id": job.request.request_id,
                    "lease_id": job.lease.lease_id,
                }))
                .send()
                .await
                .map_err(|_| Code::BAD_GATEWAY)?;
            if !resp.status().is_success() {
                return Err(Code::CONFLICT);
            }
            resp.json().await.map_err(|_| Code::BAD_GATEWAY)?
        }
        JobTarget::Draft => {
            let up = s.draft.as_ref().ok_or(Code::SERVICE_UNAVAILABLE)?;
            let resp = s
                .http
                .post(format!("{}/internal/bridge/renew", up.url))
                .bearer_auth(&up.submit_token)
                .json(&json!({
                    "worker_id": job.draft_worker_key,
                    "request_id": job.request.request_id,
                    "lease_id": job.lease.lease_id,
                }))
                .send()
                .await
                .map_err(|_| Code::BAD_GATEWAY)?;
            if !resp.status().is_success() {
                return Err(Code::CONFLICT);
            }
            resp.json().await.map_err(|_| Code::BAD_GATEWAY)?
        }
    };

    let expires_at = renewed.expires_at as f64;
    if let Some(entry) = s.state.lock().unwrap().active_jobs.get_mut(&job_id) {
        entry.lease = renewed;
    }
    Ok(Json(json!({ "ok": true, "lease_expires_at": expires_at })))
}

async fn legacy_job_complete(
    State(s): State<App>,
    Path(job_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, Code> {
    let caller = s.authenticate(&headers).await?;
    let map = body.as_object().ok_or(Code::BAD_REQUEST)?;
    let worker_id = map
        .get("worker_id")
        .and_then(Value::as_str)
        .ok_or(Code::BAD_REQUEST)?;
    let lease_epoch = map
        .get("lease_epoch")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .ok_or(Code::BAD_REQUEST)?;
    let result_obj = map
        .get("result")
        .or_else(|| map.get("result_payload"))
        .and_then(Value::as_object)
        .ok_or(Code::BAD_REQUEST)?;

    let (outcome, failure_class, detail) = classify_legacy_result(result_obj)?;

    let job = {
        let mut st = s.state.lock().unwrap();
        let matches = st.active_jobs.get(&job_id).is_some_and(|e| {
            e.member_id == caller.member_id
                && e.worker_id == worker_id
                && e.lease_epoch == lease_epoch
        });
        if !matches {
            return Err(Code::CONFLICT);
        }
        st.active_jobs.remove(&job_id).ok_or(Code::CONFLICT)?
    };

    let trusted_flag = matches!(outcome, Outcome::Passed | Outcome::Failed);
    let receipt = Receipt::from_request_and_lease(
        &job.request,
        &job.lease,
        outcome,
        failure_class,
        trusted_flag,
        detail,
    );

    match job.target {
        JobTarget::Trusted => {
            if !caller.trusted {
                return Err(Code::FORBIDDEN);
            }
            let up = s.trusted.as_ref().ok_or(Code::SERVICE_UNAVAILABLE)?;
            let resp = s
                .http
                .post(format!("{}/v1/complete", up.url))
                .bearer_auth(&up.worker_token)
                .json(&receipt)
                .send()
                .await
                .map_err(|_| Code::BAD_GATEWAY)?;
            if !resp.status().is_success() {
                return Err(Code::CONFLICT);
            }
        }
        JobTarget::Draft => {
            let up = s.draft.as_ref().ok_or(Code::SERVICE_UNAVAILABLE)?;
            let resp = s
                .http
                .post(format!("{}/internal/bridge/complete", up.url))
                .bearer_auth(&up.submit_token)
                .json(&json!({
                    "worker_id": job.draft_worker_key,
                    "receipt": receipt,
                }))
                .send()
                .await
                .map_err(|_| Code::BAD_GATEWAY)?;
            if !resp.status().is_success() {
                return Err(Code::CONFLICT);
            }
        }
    }

    Ok(Json(json!({ "ok": true })))
}

async fn legacy_empty_claim(State(s): State<App>, headers: HeaderMap) -> Result<Json<Value>, Code> {
    let _ = s.authenticate(&headers).await?;
    Ok(Json(json!({ "job": Value::Null })))
}

async fn pool_summary(State(s): State<App>, headers: HeaderMap) -> Result<Json<Value>, Code> {
    s.verify_summary_auth(&headers)?;
    let now = now_secs();
    let legacy_snapshot: Vec<LegacyWorker> = {
        let mut st = s.state.lock().unwrap();
        st.reap(now);
        st.workers.values().cloned().collect()
    };

    let mut workers = Vec::new();
    let mut trusted_workers = 0usize;
    let mut draft_workers = 0usize;
    let mut busy_slots = 0i64;
    let mut total_slots = 0i64;

    for w in legacy_snapshot {
        if w.trusted {
            trusted_workers += 1;
        } else {
            draft_workers += 1;
        }
        busy_slots += i64::from(w.active_jobs.max(0));
        total_slots += i64::from(w.max_concurrency.max(1));
        workers.push(json!({
            "worker_id": w.worker_id,
            "member_id": w.member_id,
            "status": "ONLINE",
            "trusted": w.trusted,
            "participant_shared_drafts": w.participant_shared_drafts,
            "active_jobs": w.active_jobs,
            "max_concurrency": w.max_concurrency,
            "worker_version": w.worker_version,
            "health_status": "HEALTHY",
            "last_heartbeat_at": w.last_heartbeat_at as f64,
        }));
    }

    let mut queued_draft_jobs = 0u64;
    if let Some(draft_up) = &s.draft {
        if let Ok(resp) = s
            .http
            .get(format!("{}/internal/pool/summary", draft_up.url))
            .bearer_auth(&draft_up.submit_token)
            .timeout(Duration::from_millis(300))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<Value>().await {
                    queued_draft_jobs = val.get("queued_jobs").and_then(Value::as_u64).unwrap_or(0);
                    if let Some(arr) = val.get("workers").and_then(Value::as_array) {
                        for item in arr {
                            let wid = item
                                .get("worker_id")
                                .and_then(Value::as_str)
                                .unwrap_or("draft-worker");
                            let member_id = item
                                .get("member_id")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                                .unwrap_or("volunteer-draft");
                            let ready = item.get("ready").and_then(Value::as_bool).unwrap_or(true);
                            let busy = item.get("busy").and_then(Value::as_bool).unwrap_or(false);
                            let seen = item.get("last_seen").and_then(Value::as_u64).unwrap_or(now);
                            let jobs_completed = item
                                .get("jobs_completed")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                            let jobs_failed =
                                item.get("jobs_failed").and_then(Value::as_u64).unwrap_or(0);
                            draft_workers += 1;
                            if ready {
                                total_slots += 1;
                                if busy {
                                    busy_slots += 1;
                                }
                            }
                            workers.push(json!({
                                "worker_id": wid,
                                "member_id": member_id,
                                "status": if ready { "ONLINE" } else { "PROBING" },
                                "ready": ready,
                                "trusted": false,
                                "participant_shared_drafts": true,
                                "active_jobs": if ready && busy { 1 } else { 0 },
                                "max_concurrency": 1,
                                "jobs_completed": jobs_completed,
                                "jobs_failed": jobs_failed,
                                "worker_version": "participant-v3.1",
                                "health_status": if ready { "HEALTHY" } else { "STARTING" },
                                "probe_pending": !ready,
                                "last_heartbeat_at": seen as f64,
                            }));
                        }
                    }
                }
            }
        }
    }

    let online_workers = workers.len();
    Ok(Json(json!({
        "online_workers": online_workers,
        "total_workers": online_workers,
        "trusted_workers": trusted_workers,
        "draft_workers": draft_workers,
        "busy_slots": busy_slots,
        "total_slots": total_slots,
        "queued_draft_jobs": queued_draft_jobs,
        "workers": workers,
    })))
}

fn build_router(state: App) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/verifiers/heartbeat", post(legacy_heartbeat))
        .route("/api/verifiers/jobs/claim", post(legacy_claim_job))
        .route(
            "/api/verifiers/jobs/{job_id}/heartbeat",
            post(legacy_job_heartbeat),
        )
        .route(
            "/api/verifiers/jobs/{job_id}/complete",
            post(legacy_job_complete),
        )
        .route("/api/verifiers/builds/claim", post(legacy_empty_claim))
        .route(
            "/api/verifiers/certificates/claim",
            post(legacy_empty_claim),
        )
        .route("/internal/pool/summary", get(pool_summary))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

fn optional_trimmed_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind: SocketAddr = optional_trimmed_env("PM_LEGACY_BRIDGE_BIND")
        .unwrap_or_else(|| DEFAULT_BIND.into())
        .parse()?;
    if !bind.ip().is_loopback() {
        return Err(format!("refusing non-loopback bind {bind}").into());
    }
    let host_url = optional_trimmed_env("PM_LEGACY_HOST_URL")
        .unwrap_or_else(|| DEFAULT_HOST_URL.into())
        .trim_end_matches('/')
        .to_string();
    let target_tag =
        optional_trimmed_env("PM_LEGACY_TARGET_TAG").unwrap_or_else(|| DEFAULT_TARGET_TAG.into());
    let summary_token = optional_trimmed_env("PM_LEGACY_BRIDGE_TOKEN");

    let trusted = match (
        optional_trimmed_env("PM_VERIFY_URL"),
        optional_trimmed_env("PM_VERIFY_WORKER_TOKEN"),
    ) {
        (Some(url), Some(worker_token)) => {
            if worker_token.len() < 32 {
                return Err("PM_VERIFY_WORKER_TOKEN must be >= 32 bytes".into());
            }
            Some(TrustedUpstream {
                url: url.trim_end_matches('/').to_string(),
                worker_token,
            })
        }
        (None, None) => None,
        _ => {
            return Err("PM_VERIFY_URL and PM_VERIFY_WORKER_TOKEN must be set together".into());
        }
    };

    let draft = match (
        optional_trimmed_env("PM_DRAFT_URL"),
        optional_trimmed_env("PM_DRAFT_SUBMIT_TOKEN"),
    ) {
        (Some(url), Some(submit_token)) => {
            if submit_token.len() < 32 {
                return Err("PM_DRAFT_SUBMIT_TOKEN must be >= 32 bytes".into());
            }
            Some(DraftUpstream {
                url: url.trim_end_matches('/').to_string(),
                submit_token,
            })
        }
        (None, None) => None,
        _ => {
            return Err("PM_DRAFT_URL and PM_DRAFT_SUBMIT_TOKEN must be set together".into());
        }
    };

    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?;

    let server = Arc::new(BridgeServer {
        http,
        host_url,
        target_tag,
        summary_token,
        trusted,
        draft,
        state: Mutex::default(),
    });
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, build_router(server)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request as HttpRequest};
    use tower::ServiceExt;

    #[test]
    fn health_auth_distinguishes_trusted_draft_and_prover_roles() {
        let trusted = parse_health_auth(&json!({
            "ok": true,
            "version": "3.4.0",
            "member_id": "alice",
            "role": "prover",
            "roles": ["prover", "trusted_verifier"]
        }))
        .unwrap();
        assert!(trusted.trusted);
        assert_eq!(trusted.member_id, "alice");

        let draft = parse_health_auth(&json!({
            "ok": true,
            "version": "3.4.0",
            "member_id": "bob",
            "role": "prover",
            "roles": ["draft_verifier", "prover"]
        }))
        .unwrap();
        assert!(!draft.trusted);
        assert_eq!(draft.member_id, "bob");

        let prover_only = parse_health_auth(&json!({
            "ok": true,
            "version": "3.4.0",
            "member_id": "carol",
            "role": "prover",
            "roles": ["prover"]
        }));
        assert_eq!(prover_only.unwrap_err(), Code::FORBIDDEN);
    }

    #[test]
    fn classify_legacy_outcomes_respects_protocol_invariants() {
        let passed = json!({"ok": true, "guard_ok": true, "compiler_checked": true});
        assert_eq!(
            classify_legacy_result(passed.as_object().unwrap()).unwrap(),
            (Outcome::Passed, None, None)
        );

        let rejected = json!({"ok": false, "guard_ok": true, "compiler_checked": true, "diagnostic": "type mismatch"});
        let (o, f, d) = classify_legacy_result(rejected.as_object().unwrap()).unwrap();
        assert_eq!(o, Outcome::Failed);
        assert_eq!(f, Some(FailureClass::ProofRejected));
        assert_eq!(d.as_deref(), Some("type mismatch"));

        let oom = json!({"ok": false, "guard_ok": true, "compiler_checked": false, "compile_cgroup_oom_kill": true});
        let (o, f, _) = classify_legacy_result(oom.as_object().unwrap()).unwrap();
        assert_eq!(o, Outcome::InfraFault);
        assert_eq!(f, Some(FailureClass::ResourceLimit));

        let env_err = json!({"ok": false, "guard_ok": true, "compiler_checked": false, "execution_class": "ENV_FAULT"});
        let (o, f, _) = classify_legacy_result(env_err.as_object().unwrap()).unwrap();
        assert_eq!(o, Outcome::InfraFault);
        assert_eq!(f, Some(FailureClass::Environment));
    }

    #[tokio::test]
    async fn heartbeat_and_pool_summary_roundtrip() {
        // Spin up a tiny mock pm-host /api/health
        let host_app = Router::new().route(
            "/api/health",
            get(|| async {
                Json(json!({
                    "ok": true,
                    "version": "3.4.0",
                    "member_id": "alice",
                    "role": "prover",
                    "roles": ["prover", "trusted_verifier"]
                }))
            }),
        );
        let host_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_addr = host_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(host_listener, host_app).await.unwrap();
        });

        let server = Arc::new(BridgeServer {
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            host_url: format!("http://{host_addr}"),
            target_tag: "participant-v3.1.0".into(),
            summary_token: Some("summary-secret-0123456789abcdef0123".into()),
            trusted: None,
            draft: None,
            state: Mutex::default(),
        });
        let app = build_router(server);

        let hb_body = json!({
            "worker_id": "legacy-w1",
            "backend": "lean",
            "worker_version": "4.0.0",
            "max_concurrency": 2,
            "active_jobs": 0,
            "capabilities": {
                "participant_shared_drafts": true,
                "inventory_batch": {"id": "batch123", "index": 0, "total": 1},
                "selfcheck": {"result": {"id": "chk999", "checks": {"L1": {"ok": true}}}}
            }
        });
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/verifiers/heartbeat")
                    .header("authorization", "Bearer pmt_valid")
                    .header("content-type", "application/json")
                    .body(Body::from(hb_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), Code::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        let hb_reply: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(hb_reply["ok"], true);
        assert_eq!(hb_reply["health_status"], "HEALTHY");
        assert_eq!(hb_reply["protocol_version"], 1);
        assert_eq!(hb_reply["selfcheck_accepted"], "chk999");
        assert_eq!(hb_reply["selfcheck_confirmed"], "chk999");
        assert_eq!(hb_reply["participant_shared_drafts"], true);
        assert_eq!(hb_reply["inventory_batch"], "batch123");

        // Unauthorized summary request is rejected
        let unauth = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/internal/pool/summary")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), Code::UNAUTHORIZED);

        // Authorized summary includes legacy-w1
        let summary_resp = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/internal/pool/summary")
                    .header(
                        "authorization",
                        "Bearer summary-secret-0123456789abcdef0123",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(summary_resp.status(), Code::OK);
        let sbytes = axum::body::to_bytes(summary_resp.into_body(), 65536)
            .await
            .unwrap();
        let summary: Value = serde_json::from_slice(&sbytes).unwrap();
        assert_eq!(summary["online_workers"], 1);
        assert_eq!(summary["trusted_workers"], 1);
        assert_eq!(summary["total_slots"], 2);
        assert_eq!(summary["workers"][0]["worker_id"], "legacy-w1");
        assert_eq!(summary["workers"][0]["trusted"], true);
    }

    #[tokio::test]
    async fn draft_caller_cannot_claim_trusted_job_and_trusted_caller_roundtrips() {
        let host_app = Router::new().route(
            "/api/health",
            get(|headers: HeaderMap| async move {
                let tok = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if tok == "Bearer pmt_trusted" {
                    Json(json!({
                        "ok": true, "version": "3.4.0", "member_id": "op1",
                        "role": "prover", "roles": ["prover", "trusted_verifier"]
                    }))
                } else {
                    Json(json!({
                        "ok": true, "version": "3.4.0", "member_id": "vol1",
                        "role": "prover", "roles": ["draft_verifier", "prover"]
                    }))
                }
            }),
        );
        let host_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_addr = host_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(host_listener, host_app).await.unwrap();
        });

        let source = "theorem t : True := by trivial\n";
        let sha = hex::encode(Sha256::digest(source.as_bytes()));
        let req_obj = Request {
            schema_version: 1,
            request_id: "req-trusted-1".into(),
            project_id: "goldbach".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id: "w-1".into(),
            work_version: 1,
            delivery_id: "d-1".into(),
            capability: "lean4:l1".into(),
            environment_id: "lean436".into(),
            content_sha256: sha,
        };
        let lease_obj = ExecutionLease {
            lease_id: "lease-0000000000000001".into(),
            request_id: "req-trusted-1".into(),
            worker_id: "trusted-worker-1".into(),
            epoch: 1,
            attempt: 1,
            acquired_at: now_secs(),
            expires_at: now_secs() + 120,
        };
        let completed_outcome = Arc::new(Mutex::new(None::<Outcome>));
        let completed_clone = completed_outcome.clone();
        let req_c = req_obj.clone();
        let lease_c = lease_obj.clone();
        let req_p = req_obj.clone();
        let lease_r = lease_obj.clone();
        let trusted_app = Router::new()
            .route(
                "/v1/claim",
                post(move || {
                    let r = req_c.clone();
                    let l = lease_c.clone();
                    async move { Json(json!({ "request": r, "lease": l })) }
                }),
            )
            .route(
                "/v1/payload",
                post(move || {
                    let r = req_p.clone();
                    async move {
                        Json(json!({
                            "request": r,
                            "source": source,
                            "signatures": ["theorem t : True"],
                            "allowed_imports": ["Init", "Mathlib"],
                            "target_module": null
                        }))
                    }
                }),
            )
            .route(
                "/v1/renew",
                post(move || {
                    let mut l = lease_r.clone();
                    l.expires_at += 60;
                    async move { Json(l) }
                }),
            )
            .route(
                "/v1/complete",
                post(move |Json(receipt): Json<Receipt>| {
                    let slot = completed_clone.clone();
                    async move {
                        assert!(receipt.validate().is_ok());
                        assert_eq!(receipt.worker_id, "trusted-worker-1");
                        assert!(receipt.trusted);
                        *slot.lock().unwrap() = Some(receipt.outcome);
                        Json(json!({ "status": "completed" }))
                    }
                }),
            );
        let trusted_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trusted_addr = trusted_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(trusted_listener, trusted_app).await.unwrap();
        });

        let server = Arc::new(BridgeServer {
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            host_url: format!("http://{host_addr}"),
            target_tag: "participant-v3.1.0".into(),
            summary_token: None,
            trusted: Some(TrustedUpstream {
                url: format!("http://{trusted_addr}"),
                worker_token: "worker-secret-0123456789abcdef012345".into(),
            }),
            draft: None,
            state: Mutex::default(),
        });
        let app = build_router(server);

        // Draft caller MUST NOT claim from trusted upstream
        let draft_claim = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/verifiers/jobs/claim")
                    .header("authorization", "Bearer pmt_draft")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"worker_id": "v1", "backend": "lean", "wait_seconds": 0})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(draft_claim.status(), Code::OK);
        let dbytes = axum::body::to_bytes(draft_claim.into_body(), 65536)
            .await
            .unwrap();
        let dval: Value = serde_json::from_slice(&dbytes).unwrap();
        assert!(dval["job"].is_null());

        // Trusted caller claims, renews, and completes the trusted job
        let trusted_claim = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/verifiers/jobs/claim")
                    .header("authorization", "Bearer pmt_trusted")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"worker_id": "t1", "backend": "lean", "wait_seconds": 0})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(trusted_claim.status(), Code::OK);
        let tbytes = axum::body::to_bytes(trusted_claim.into_body(), 65536)
            .await
            .unwrap();
        let tval: Value = serde_json::from_slice(&tbytes).unwrap();
        let job_id = tval["job"]["job_id"].as_str().unwrap().to_string();
        assert_eq!(tval["job"]["expected_signature"], "theorem t : True");
        assert_eq!(tval["job"]["allow_sorry"], false);
        assert_eq!(tval["job"]["overlay_modules"], json!([]));

        let hb = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri(format!("/api/verifiers/jobs/{job_id}/heartbeat"))
                    .header("authorization", "Bearer pmt_trusted")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"worker_id": "t1", "lease_epoch": 1}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hb.status(), Code::OK);

        let comp = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri(format!("/api/verifiers/jobs/{job_id}/complete"))
                    .header("authorization", "Bearer pmt_trusted")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "worker_id": "t1",
                            "lease_epoch": 1,
                            "result": {
                                "ok": true,
                                "guard_ok": true,
                                "backend": "lean",
                                "compiler_checked": true,
                                "duration_ms": 42
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(comp.status(), Code::OK);
        assert_eq!(*completed_outcome.lock().unwrap(), Some(Outcome::Passed));
    }

    #[test]
    fn classify_legacy_result_extracts_diagnostic_or_errors_detail() {
        let m1 = json!({
            "ok": false,
            "guard_ok": true,
            "compiler_checked": true,
            "diagnostic": "/tmp/proof.lean:3:2: error: unknown tactic",
            "lean_error_digest": "short digest"
        });
        let (o1, fc1, d1) = classify_legacy_result(m1.as_object().unwrap()).unwrap();
        assert_eq!(o1, Outcome::Failed);
        assert_eq!(fc1, Some(FailureClass::ProofRejected));
        assert_eq!(
            d1.as_deref(),
            Some("/tmp/proof.lean:3:2: error: unknown tactic")
        );

        let m2 = json!({
            "ok": false,
            "guard_ok": true,
            "compiler_checked": true,
            "errors": ["line 1 error", "line 2 error"]
        });
        let (_, _, d2) = classify_legacy_result(m2.as_object().unwrap()).unwrap();
        assert_eq!(d2.as_deref(), Some("line 1 error\nline 2 error"));
    }
}
