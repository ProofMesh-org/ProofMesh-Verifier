//! Unified worker authentication supporting static operator tokens and
//! live Host-verified participant PATs (`pmt_*`).
//!
//! Security boundary:
//! - Idle long-poll claims may reuse a short 10s cache to protect Host/PG.
//! - Dispatching a trusted L1 job, renewing a trusted lease, or completing a
//!   trusted job for HMAC signing ALWAYS forces a fresh loopback `/api/health`
//!   check (`fresh = true`) so live demotions and revocations take effect with
//!   zero grace window.

use axum::http::{header, HeaderMap, StatusCode as Code};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

const PAT_CACHE_TTL: Duration = Duration::from_secs(10);
const PAT_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_PAT_CACHE_ENTRIES: usize = 4096;
const MAX_PAT_NEGATIVE_CACHE_ENTRIES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerIdentity {
    /// Canonical identifier recorded in leases, signed receipts, and stats.
    /// Static workers use `PM_VERIFY_WORKER_ID`; PAT workers use `draft-<12hex>`.
    pub worker_id: String,
    /// Full 64-char SHA-256 hex of the PAT (present only for PAT workers, used
    /// by transitional `/v1/draft/enroll` & `/v1/draft/plan` wire translation).
    pub raw_pat_hash: Option<String>,
    /// Authenticated ProofMesh member ID (present for PAT workers).
    pub member_id: Option<String>,
    /// Whether this worker currently holds formal acceptance authority
    /// (`trusted_verifier` PAT role or static operator token).
    pub trusted: bool,
    /// True for the operator's static `PM_VERIFY_WORKER_TOKEN`.
    pub is_static: bool,
}

#[derive(Clone)]
struct CachedPat {
    member_id: String,
    trusted: bool,
    fetched_at: Instant,
}

pub struct StaticWorkerAuth {
    pub token_sha256: [u8; 32],
    pub worker_id: String,
}

pub struct PatHostAuth {
    http: reqwest::Client,
    host_url: String,
    cache: Mutex<HashMap<[u8; 32], CachedPat>>,
    negative_cache: Mutex<HashMap<[u8; 32], Instant>>,
    negative_cache_ttl: Duration,
    max_negative_entries: usize,
}

impl PatHostAuth {
    pub fn new(host_url: String) -> Result<Self, &'static str> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(6))
            .build()
            .map_err(|_| "failed to construct loopback HTTP client")?;
        Ok(Self {
            http,
            host_url: host_url.trim_end_matches('/').to_owned(),
            cache: Mutex::new(HashMap::new()),
            negative_cache: Mutex::new(HashMap::new()),
            negative_cache_ttl: PAT_NEGATIVE_CACHE_TTL,
            max_negative_entries: MAX_PAT_NEGATIVE_CACHE_ENTRIES,
        })
    }

    #[cfg(test)]
    pub fn with_negative_cache_ttl(mut self, ttl: Duration) -> Self {
        self.negative_cache_ttl = ttl;
        self
    }

    #[cfg(test)]
    pub fn with_negative_cache_capacity(mut self, max_entries: usize) -> Self {
        self.max_negative_entries = max_entries;
        self
    }

    pub fn host_url(&self) -> &str {
        &self.host_url
    }

    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    fn invalidate(&self, hash: &[u8; 32]) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.remove(hash);
        }
    }

    fn clear_negative(&self, hash: &[u8; 32]) {
        if let Ok(mut cache) = self.negative_cache.lock() {
            cache.remove(hash);
        }
    }

    fn lookup_negative(&self, hash: &[u8; 32]) -> bool {
        if self.negative_cache_ttl.is_zero() || self.max_negative_entries == 0 {
            return false;
        }
        let Ok(cache) = self.negative_cache.lock() else {
            return false;
        };
        cache
            .get(hash)
            .is_some_and(|at| at.elapsed() < self.negative_cache_ttl)
    }

    fn store_negative(&self, hash: [u8; 32]) {
        if self.negative_cache_ttl.is_zero() || self.max_negative_entries == 0 {
            return;
        }
        if let Ok(mut cache) = self.negative_cache.lock() {
            let now = Instant::now();
            if cache.len() >= self.max_negative_entries && !cache.contains_key(&hash) {
                cache.retain(|_, at| now.saturating_duration_since(*at) < self.negative_cache_ttl);
                if cache.len() >= self.max_negative_entries {
                    let evict_count = (self.max_negative_entries / 4)
                        .max(1)
                        .max(cache.len() + 1 - self.max_negative_entries)
                        .min(cache.len());
                    let mut ages: Vec<(Instant, [u8; 32])> =
                        cache.iter().map(|(&k, &at)| (at, k)).collect();
                    if evict_count >= ages.len() {
                        cache.clear();
                    } else {
                        ages.select_nth_unstable_by_key(evict_count, |(at, _)| *at);
                        for (_, key) in ages.into_iter().take(evict_count) {
                            cache.remove(&key);
                        }
                    }
                }
            }
            cache.insert(hash, now);
        }
    }

    /// Evict every cached PAT belonging to `member_id` (case-insensitive) so a
    /// member-wide quarantine takes effect at 0ms across sibling PATs.
    pub fn invalidate_member(&self, member_id: &str) {
        let target = member_id.trim();
        if target.is_empty() {
            return;
        }
        if let Ok(mut cache) = self.cache.lock() {
            cache.retain(|_, v| !v.member_id.eq_ignore_ascii_case(target));
        }
    }

    fn lookup_cached(&self, hash: &[u8; 32], max_age: Duration) -> Option<CachedPat> {
        let cache = self.cache.lock().ok()?;
        let entry = cache.get(hash)?;
        (entry.fetched_at.elapsed() <= max_age).then(|| entry.clone())
    }

    fn store_cached(&self, hash: [u8; 32], entry: CachedPat) {
        if let Ok(mut cache) = self.cache.lock() {
            if cache.len() >= MAX_PAT_CACHE_ENTRIES && !cache.contains_key(&hash) {
                cache.retain(|_, v| v.fetched_at.elapsed() <= PAT_CACHE_TTL);
                if cache.len() >= MAX_PAT_CACHE_ENTRIES {
                    cache.clear();
                }
            }
            cache.insert(hash, entry);
        }
    }
}

pub struct Authenticator {
    host_token_sha256: [u8; 32],
    static_worker: Option<StaticWorkerAuth>,
    pat_host: Option<PatHostAuth>,
}

impl Authenticator {
    pub fn new(
        host_token_sha256: [u8; 32],
        static_worker: Option<StaticWorkerAuth>,
        pat_host: Option<PatHostAuth>,
    ) -> Self {
        Self {
            host_token_sha256,
            static_worker,
            pat_host,
        }
    }

    pub fn pat_host(&self) -> Option<&PatHostAuth> {
        self.pat_host.as_ref()
    }

    pub fn verify_host(&self, headers: &HeaderMap) -> Result<(), Code> {
        let token = extract_bearer(headers)?;
        if bool::from(
            Sha256::digest(token.as_bytes())
                .as_slice()
                .ct_eq(&self.host_token_sha256),
        ) {
            Ok(())
        } else {
            Err(Code::UNAUTHORIZED)
        }
    }

    /// Authenticate a worker call. When `fresh` is true, PAT credentials bypass
    /// the short cache and query `GET /api/health` synchronously.
    pub async fn authenticate_worker(
        &self,
        headers: &HeaderMap,
        fresh: bool,
    ) -> Result<WorkerIdentity, Code> {
        self.authenticate_worker_with_max_age(
            headers,
            if fresh { Duration::ZERO } else { PAT_CACHE_TTL },
        )
        .await
    }

    pub async fn authenticate_worker_with_max_age(
        &self,
        headers: &HeaderMap,
        max_cache_age: Duration,
    ) -> Result<WorkerIdentity, Code> {
        let token = extract_bearer(headers)?;
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();

        if let Some(st) = &self.static_worker {
            if bool::from(digest.as_slice().ct_eq(&st.token_sha256)) {
                return Ok(WorkerIdentity {
                    worker_id: st.worker_id.clone(),
                    raw_pat_hash: None,
                    member_id: None,
                    trusted: true,
                    is_static: true,
                });
            }
        }

        let Some(pat_host) = &self.pat_host else {
            return Err(Code::UNAUTHORIZED);
        };
        if !token.starts_with("pmt_") {
            return Err(Code::UNAUTHORIZED);
        }

        let raw_hex = hex::encode(digest);
        let worker_id = format!("draft-{}", &raw_hex[..12]);

        if !max_cache_age.is_zero() {
            if pat_host.lookup_negative(&digest) {
                return Err(Code::UNAUTHORIZED);
            }
            if let Some(cached) = pat_host.lookup_cached(&digest, max_cache_age) {
                return Ok(WorkerIdentity {
                    worker_id,
                    raw_pat_hash: Some(raw_hex),
                    member_id: Some(cached.member_id),
                    trusted: cached.trusted,
                    is_static: false,
                });
            }
        }

        let resp = pat_host
            .http
            .get(format!("{}/api/health", pat_host.host_url))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| Code::BAD_GATEWAY)?;
        let status = resp.status();
        if status == Code::TOO_MANY_REQUESTS {
            return Err(Code::TOO_MANY_REQUESTS);
        }
        if status == Code::UNAUTHORIZED {
            pat_host.invalidate(&digest);
            pat_host.store_negative(digest);
            return Err(Code::UNAUTHORIZED);
        }
        if status == Code::FORBIDDEN {
            pat_host.invalidate(&digest);
            return Err(Code::FORBIDDEN);
        }
        if !status.is_success() {
            pat_host.invalidate(&digest);
            return Err(if status.is_server_error() {
                Code::BAD_GATEWAY
            } else {
                Code::UNAUTHORIZED
            });
        }
        let body: Value = resp.json().await.map_err(|_| Code::BAD_GATEWAY)?;
        let (member_id, trusted) = match parse_health_identity(&body) {
            Ok(parsed) => parsed,
            Err(code) => {
                pat_host.invalidate(&digest);
                return Err(code);
            }
        };
        pat_host.clear_negative(&digest);
        pat_host.store_cached(
            digest,
            CachedPat {
                member_id: member_id.clone(),
                trusted,
                fetched_at: Instant::now(),
            },
        );
        Ok(WorkerIdentity {
            worker_id,
            raw_pat_hash: Some(raw_hex),
            member_id: Some(member_id),
            trusted,
            is_static: false,
        })
    }
}

pub fn extract_bearer(headers: &HeaderMap) -> Result<&str, Code> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|tok| !tok.is_empty())
        .ok_or(Code::UNAUTHORIZED)?;
    if values.next().is_some() {
        return Err(Code::UNAUTHORIZED);
    }
    Ok(value)
}

pub fn parse_health_identity(health: &Value) -> Result<(String, bool), Code> {
    if health.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(Code::UNAUTHORIZED);
    }
    let member_id = health
        .get("member_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .ok_or(Code::FORBIDDEN)?
        .to_owned();

    let mut roles = Vec::new();
    if let Some(arr) = health.get("roles").and_then(Value::as_array) {
        for item in arr {
            if let Some(role) = item.as_str() {
                roles.push(role.to_ascii_lowercase());
            }
        }
    }
    if let Some(role) = health.get("role").and_then(Value::as_str) {
        let lower = role.to_ascii_lowercase();
        if !roles.contains(&lower) {
            roles.push(lower);
        }
    }

    let trusted = roles.iter().any(|r| r == "trusted_verifier");
    let draft = roles
        .iter()
        .any(|r| r == "draft_verifier" || r == "verifier");
    if !trusted && !draft {
        return Err(Code::FORBIDDEN);
    }
    Ok((member_id, trusted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_health_supports_combined_roles_and_rejects_non_verifiers() {
        assert_eq!(
            parse_health_identity(&json!({
                "ok": true,
                "member_id": "alice",
                "role": "planner",
                "roles": ["planner", "draft_verifier"]
            })),
            Ok(("alice".into(), false))
        );
        assert_eq!(
            parse_health_identity(&json!({
                "ok": true,
                "member_id": "bob",
                "role": "planner",
                "roles": ["planner", "trusted_verifier"]
            })),
            Ok(("bob".into(), true))
        );
        assert_eq!(
            parse_health_identity(&json!({
                "ok": true,
                "member_id": "carol",
                "role": "prover",
                "roles": ["prover", "admin"]
            })),
            Err(Code::FORBIDDEN)
        );
        assert_eq!(
            parse_health_identity(&json!({
                "ok": false,
                "member_id": "alice",
                "role": "draft_verifier"
            })),
            Err(Code::UNAUTHORIZED)
        );
    }

    #[test]
    fn invalidate_member_evicts_all_sibling_pats_case_insensitively() {
        let host = PatHostAuth::new("http://127.0.0.1:8788".into()).unwrap();
        let h1 = [1u8; 32];
        let h2 = [2u8; 32];
        let h3 = [3u8; 32];
        host.store_cached(
            h1,
            CachedPat {
                member_id: "Mallory".into(),
                trusted: true,
                fetched_at: Instant::now(),
            },
        );
        host.store_cached(
            h2,
            CachedPat {
                member_id: "mallory".into(),
                trusted: true,
                fetched_at: Instant::now(),
            },
        );
        host.store_cached(
            h3,
            CachedPat {
                member_id: "alice".into(),
                trusted: true,
                fetched_at: Instant::now(),
            },
        );
        host.invalidate_member("MALLORY");
        assert!(host.lookup_cached(&h1, PAT_CACHE_TTL).is_none());
        assert!(host.lookup_cached(&h2, PAT_CACHE_TTL).is_none());
        assert!(host.lookup_cached(&h3, PAT_CACHE_TTL).is_some());
    }

    async fn spawn_scripted_health(
        state: std::sync::Arc<Mutex<(Code, Value)>>,
        hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> String {
        use axum::{extract::State, routing::get, Json, Router};
        use std::sync::atomic::Ordering;
        use tokio::net::TcpListener;

        #[derive(Clone)]
        struct S {
            reply: std::sync::Arc<Mutex<(Code, Value)>>,
            hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }

        async fn health(State(s): State<S>) -> (Code, Json<Value>) {
            s.hits.fetch_add(1, Ordering::SeqCst);
            let (code, body) = s.reply.lock().unwrap().clone();
            (code, Json(body))
        }

        let app = Router::new()
            .route("/api/health", get(health))
            .with_state(S { reply: state, hits });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn bearer_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn negative_cache_absorbs_401_storms_and_expires_after_ttl() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let reply = Arc::new(Mutex::new((Code::UNAUTHORIZED, json!({ "ok": false }))));
        let hits = Arc::new(AtomicUsize::new(0));
        let url = spawn_scripted_health(reply.clone(), hits.clone()).await;
        let auth = Authenticator::new(
            [0u8; 32],
            None,
            Some(
                PatHostAuth::new(url)
                    .unwrap()
                    .with_negative_cache_ttl(Duration::from_millis(80)),
            ),
        );
        let headers = bearer_headers("pmt_revoked_worker_token");

        // First call queries Host /api/health and caches the 401.
        assert_eq!(
            auth.authenticate_worker(&headers, false).await,
            Err(Code::UNAUTHORIZED)
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Repeated non-fresh calls hit negative cache without touching Host.
        for _ in 0..5 {
            assert_eq!(
                auth.authenticate_worker(&headers, false).await,
                Err(Code::UNAUTHORIZED)
            );
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // `fresh = true` bypasses the negative cache and queries Host synchronously.
        assert_eq!(
            auth.authenticate_worker(&headers, true).await,
            Err(Code::UNAUTHORIZED)
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // Once TTL expires, non-fresh calls re-query Host.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            auth.authenticate_worker(&headers, false).await,
            Err(Code::UNAUTHORIZED)
        );
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        // If a fresh check later succeeds, the negative cache entry is cleared.
        *reply.lock().unwrap() = (
            Code::OK,
            json!({ "ok": true, "member_id": "alice", "roles": ["draft_verifier"] }),
        );
        let id = auth.authenticate_worker(&headers, true).await.unwrap();
        assert_eq!(id.member_id.as_deref(), Some("alice"));
        assert_eq!(hits.load(Ordering::SeqCst), 4);
        assert!(auth.authenticate_worker(&headers, false).await.is_ok());
        assert_eq!(hits.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn negative_cache_evicts_positive_entry_and_never_caches_429_5xx_or_403() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let reply = Arc::new(Mutex::new((
            Code::OK,
            json!({ "ok": true, "member_id": "bob", "roles": ["trusted_verifier"] }),
        )));
        let hits = Arc::new(AtomicUsize::new(0));
        let url = spawn_scripted_health(reply.clone(), hits.clone()).await;
        let auth = Authenticator::new([0u8; 32], None, Some(PatHostAuth::new(url).unwrap()));
        let headers = bearer_headers("pmt_live_then_revoked");

        // Warm positive cache, then revoke on Host and force fresh check -> evicts positive + stores negative.
        assert!(auth.authenticate_worker(&headers, false).await.is_ok());
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        *reply.lock().unwrap() = (Code::UNAUTHORIZED, json!({ "ok": false }));
        assert_eq!(
            auth.authenticate_worker(&headers, true).await,
            Err(Code::UNAUTHORIZED)
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        // Positive cache was evicted and negative cache now serves 401 without hitting Host.
        assert_eq!(
            auth.authenticate_worker(&headers, false).await,
            Err(Code::UNAUTHORIZED)
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // 429, 502/503, HTTP 403, and 200 non-verifier (403) MUST NOT be negative-cached.
        for (token, host_reply, expected) in [
            (
                "pmt_rate_limited",
                (Code::TOO_MANY_REQUESTS, json!({ "error": "rate_limited" })),
                Code::TOO_MANY_REQUESTS,
            ),
            (
                "pmt_host_502",
                (Code::BAD_GATEWAY, json!({ "error": "upstream" })),
                Code::BAD_GATEWAY,
            ),
            (
                "pmt_host_503",
                (Code::SERVICE_UNAVAILABLE, json!({ "error": "maint" })),
                Code::BAD_GATEWAY,
            ),
            (
                "pmt_host_403",
                (Code::FORBIDDEN, json!({ "error": "forbidden" })),
                Code::FORBIDDEN,
            ),
            (
                "pmt_non_verifier_200",
                (
                    Code::OK,
                    json!({ "ok": true, "member_id": "carol", "roles": ["prover"] }),
                ),
                Code::FORBIDDEN,
            ),
        ] {
            *reply.lock().unwrap() = host_reply;
            let h = bearer_headers(token);
            let before = hits.load(Ordering::SeqCst);
            assert_eq!(auth.authenticate_worker(&h, false).await, Err(expected));
            assert_eq!(auth.authenticate_worker(&h, false).await, Err(expected));
            assert_eq!(
                hits.load(Ordering::SeqCst),
                before + 2,
                "{token} ({expected}) must not be negative-cached"
            );
        }
    }

    #[test]
    fn negative_cache_enforces_bounded_capacity() {
        let host = PatHostAuth::new("http://127.0.0.1:8788".into())
            .unwrap()
            .with_negative_cache_capacity(4);
        for i in 0u8..25 {
            let mut h = [0u8; 32];
            h[0] = i;
            host.store_negative(h);
            let len = host.negative_cache.lock().unwrap().len();
            assert!(len <= 4, "negative cache len {len} exceeded cap 4");
        }
        let mut last = [0u8; 32];
        last[0] = 24;
        assert!(host.lookup_negative(&last));
    }
}
