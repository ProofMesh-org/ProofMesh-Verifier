use super::*;
use axum::http::{header, HeaderMap, StatusCode as Code};
use serde_json::{json, Value};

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

#[tokio::test]
async fn health_check_concurrency_limit_returns_429_and_recovers() {
    use axum::{extract::State, routing::get, Json, Router};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio::sync::{Barrier, Notify};

    #[derive(Clone)]
    struct SlowState {
        barrier: Arc<Barrier>,
        release: Arc<Notify>,
        gate_open: Arc<std::sync::atomic::AtomicBool>,
        hits: Arc<AtomicUsize>,
    }

    async fn slow_health(State(s): State<SlowState>) -> (Code, Json<Value>) {
        s.hits.fetch_add(1, Ordering::SeqCst);
        if !s.gate_open.load(Ordering::SeqCst) {
            s.barrier.wait().await;
            s.release.notified().await;
        }
        (
            Code::OK,
            Json(json!({ "ok": true, "member_id": "alice", "roles": ["draft_verifier"] })),
        )
    }

    let barrier = Arc::new(Barrier::new(MAX_CONCURRENT_HOST_HEALTH_CHECKS + 1));
    let release = Arc::new(Notify::new());
    let gate_open = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route("/api/health", get(slow_health))
        .with_state(SlowState {
            barrier: barrier.clone(),
            release: release.clone(),
            gate_open: gate_open.clone(),
            hits: hits.clone(),
        });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let auth = Arc::new(Authenticator::new(
        [0u8; 32],
        None,
        Some(PatHostAuth::new(format!("http://{addr}")).unwrap()),
    ));

    // Pre-populate one cached PAT before saturating health slots.
    gate_open.store(true, Ordering::SeqCst);
    let cached_headers = bearer_headers("pmt_cached_worker");
    assert!(auth
        .authenticate_worker(&cached_headers, false)
        .await
        .is_ok());
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Block all MAX_CONCURRENT_HOST_HEALTH_CHECKS slots on slow /api/health calls.
    gate_open.store(false, Ordering::SeqCst);
    let mut in_flight = Vec::new();
    for i in 0..MAX_CONCURRENT_HOST_HEALTH_CHECKS {
        let auth = auth.clone();
        in_flight.push(tokio::spawn(async move {
            let h = bearer_headers(&format!("pmt_slot_worker_{i}"));
            auth.authenticate_worker(&h, false).await
        }));
    }
    // Wait until all 16 requests have entered the slow handler (holding all permits).
    barrier.wait().await;

    // A cached PAT still succeeds immediately while all 16 Host health slots are busy.
    assert!(auth
        .authenticate_worker(&cached_headers, false)
        .await
        .is_ok());

    // The 17th uncached PAT times out waiting for a permit and gets 429 TOO_MANY_REQUESTS.
    let overflow_headers = bearer_headers("pmt_overflow_worker");
    assert_eq!(
        auth.authenticate_worker(&overflow_headers, false).await,
        Err(Code::TOO_MANY_REQUESTS)
    );

    // Release all 16 blocked health checks and open the gate.
    gate_open.store(true, Ordering::SeqCst);
    release.notify_waiters();
    for handle in in_flight {
        assert!(handle.await.unwrap().is_ok());
    }

    // After slots are released, the previously rejected PAT authenticates cleanly.
    let id = auth
        .authenticate_worker(&overflow_headers, false)
        .await
        .unwrap();
    assert_eq!(id.member_id.as_deref(), Some("alice"));
}
