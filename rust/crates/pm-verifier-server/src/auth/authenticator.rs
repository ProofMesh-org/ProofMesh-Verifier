use super::{
    extract_bearer, parse_health_identity, Authenticator, CachedPat, PatHostAuth, StaticWorkerAuth,
    WorkerIdentity, PAT_CACHE_TTL,
};
use axum::http::{HeaderMap, StatusCode as Code};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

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

        let _health_slot = pat_host
            .acquire_health_slot()
            .await
            .ok_or(Code::TOO_MANY_REQUESTS)?;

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
