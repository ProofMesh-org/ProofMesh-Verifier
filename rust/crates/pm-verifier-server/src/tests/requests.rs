fn kid_header(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get(SIGNATURE_KID_HEADER)
        .and_then(|v| v.to_str().ok())
}

async fn send_req(
    router: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (Code, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = match body {
        Some(val) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(val.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    // Long-poll tests assert sub-2s wakeups and wrap the task in a 2s outer timeout,
    // so bound the inner long-poll wait slightly below that; non-long-poll requests
    // get a 10s ceiling so regressions fail instead of hanging the test process.
    let is_long_poll = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("x-pm-wait-secs"));
    let req_limit = Duration::from_secs(if is_long_poll { 2 } else { 10 });
    let resp = timeout(req_limit, router.clone().oneshot(req))
        .await
        .unwrap_or_else(|_| panic!("HTTP request timed out after {req_limit:?}: {method} {uri}"))
        .unwrap_or_else(|err| panic!("router oneshot failed for {method} {uri}: {err}"));
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = timeout(
        Duration::from_secs(10),
        to_bytes(resp.into_body(), 1_048_576),
    )
    .await
    .unwrap_or_else(|_| panic!("HTTP body read timed out after 10s: {method} {uri}"))
    .expect("read HTTP response body");
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, json)
}

async fn send_json(
    router: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (Code, axum::http::HeaderMap, Value) {
    send_req(router, method, uri, token, &[], body).await
}

fn module_headers<'a>(worker: &'a str, modules: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("x-pm-capability", "lean4:l1"),
        ("x-pm-environment", "lean436"),
        ("x-pm-worker-id", worker),
        ("x-pm-lean-modules", modules),
    ]
}

fn pat_worker_id(token: &str) -> String {
    format!(
        "draft-{}",
        &hex::encode(Sha256::digest(token.as_bytes()))[..12]
    )
}

async fn claim_as(router: &Router, token: &str, headers: &[(&str, &str)], expected: Code) -> Value {
    let report = json!({"protocol":1,"available_slots":1,"reason":"ready","config_id":"test-config-1","mathlib":true});
    let (code, _, _) = send_json(
        router,
        Method::POST,
        "/v1/capacity",
        Some(token),
        Some(report),
    )
    .await;
    assert_eq!(code, Code::OK);
    let (code, _, body) = send_req(
        router,
        Method::POST,
        "/v1/resource-claim",
        Some(token),
        headers,
        None,
    )
    .await;
    assert_eq!(code, expected, "{body}");
    if code == Code::OK && !body.is_null() {
        let binding = json!({"request_id":body["request"]["request_id"],"lease_id":body["lease"]["lease_id"]});
        let (code, _, _) = send_json(
            router,
            Method::POST,
            "/v1/start",
            Some(token),
            Some(binding),
        )
        .await;
        assert_eq!(code, Code::OK);
    }
    body
}
