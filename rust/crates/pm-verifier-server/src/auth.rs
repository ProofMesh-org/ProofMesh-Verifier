//! Unified worker authentication supporting static operator tokens and
//! live Host-verified participant PATs (`pmt_*`).
//!
//! Security boundary:
//! - Idle long-poll claims may reuse a short 10s cache to protect Host/PG.
//! - Dispatching a trusted L1 job, renewing a trusted lease, or completing a
//!   trusted job for HMAC signing ALWAYS forces a fresh loopback `/api/health`
//!   check (`fresh = true`) so live demotions and revocations take effect with
//!   zero grace window.

mod authenticator;
mod credentials;

pub use credentials::{extract_bearer, parse_health_identity};

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

const PAT_CACHE_TTL: Duration = Duration::from_secs(10);
const PAT_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_PAT_CACHE_ENTRIES: usize = 4096;
const MAX_PAT_NEGATIVE_CACHE_ENTRIES: usize = 4096;
const MAX_CONCURRENT_HOST_HEALTH_CHECKS: usize = 16;
const HOST_HEALTH_SLOT_WAIT: Duration = Duration::from_millis(500);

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
    health_slots: tokio::sync::Semaphore,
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
            health_slots: tokio::sync::Semaphore::new(MAX_CONCURRENT_HOST_HEALTH_CHECKS),
        })
    }

    pub(super) async fn acquire_health_slot(&self) -> Option<tokio::sync::SemaphorePermit<'_>> {
        tokio::time::timeout(HOST_HEALTH_SLOT_WAIT, self.health_slots.acquire())
            .await
            .ok()
            .and_then(Result::ok)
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

#[cfg(test)]
mod tests;
