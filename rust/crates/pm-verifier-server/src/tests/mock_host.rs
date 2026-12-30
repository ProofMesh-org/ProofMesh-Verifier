#[derive(Default)]
struct MockHostState {
    /// bearer token -> (member_id, roles)
    tokens: HashMap<String, (String, Vec<String>)>,
    quarantines: Vec<Value>,
    quarantine_fail_count: u32,
}

async fn spawn_mock_host(state: Arc<Mutex<MockHostState>>) -> String {
    async fn health(
        State(st): State<Arc<Mutex<MockHostState>>>,
        headers: axum::http::HeaderMap,
    ) -> (Code, Json<Value>) {
        let Some(tok) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
        else {
            return (Code::UNAUTHORIZED, Json(json!({ "ok": false })));
        };
        let guard = st.lock().unwrap();
        let Some((member_id, roles)) = guard.tokens.get(tok) else {
            return (Code::UNAUTHORIZED, Json(json!({ "ok": false })));
        };
        let primary = roles.first().cloned().unwrap_or_default();
        (
            Code::OK,
            Json(json!({
                "ok": true,
                "member_id": member_id,
                "role": primary,
                "roles": roles,
            })),
        )
    }
    async fn quarantine_cb(
        State(st): State<Arc<Mutex<MockHostState>>>,
        headers: axum::http::HeaderMap,
        Json(body): Json<Value>,
    ) -> Code {
        let got = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        if got != Some(CALLBACK_TOKEN) {
            return Code::UNAUTHORIZED;
        }
        let mut guard = st.lock().unwrap();
        if guard.quarantine_fail_count > 0 {
            guard.quarantine_fail_count -= 1;
            return Code::SERVICE_UNAVAILABLE;
        }
        guard.quarantines.push(body);
        Code::OK
    }

    let app = Router::new()
        .route("/api/health", get(health))
        .route("/internal/verifiers/quarantine", post(quarantine_cb))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}
