#[test]
fn options_parse_accepts_service_flags_and_rejects_secrets_or_duplicates() {
    let empty_name =
        Options::parse(["--display-name", ""].into_iter().map(ToOwned::to_owned)).unwrap();
    assert_eq!(empty_name.display_name.as_deref(), Some(""));
    let opts = Options::parse(
        [
            "--url",
            "http://127.0.0.1:8791",
            "--worker-id",
            "w-1",
            "--display-name",
            "Ada Lovelace",
            "--capability",
            "lean4:l1",
            "--environment",
            "lean436",
            "--poll-ms",
            "250",
            "--renew-secs",
            "10",
        ]
        .into_iter()
        .map(ToOwned::to_owned),
    )
    .unwrap();
    assert_eq!(opts.worker_id.as_deref(), Some("w-1"));
    assert_eq!(opts.display_name.as_deref(), Some("Ada Lovelace"));
    assert_eq!(opts.capability.as_deref(), Some("lean4:l1"));
    assert_eq!(opts.environment.as_deref(), Some("lean436"));
    assert_eq!(opts.poll_ms, Some(250));
    assert_eq!(opts.renew_secs, Some(10));

    let bad_token = Options::parse(["--token", "secret"].into_iter().map(ToOwned::to_owned));
    assert!(bad_token.is_err());
    let dup = Options::parse(
        ["--poll-ms", "100", "--poll-ms", "200"]
            .into_iter()
            .map(ToOwned::to_owned),
    );
    assert!(dup.is_err());
}

#[test]
fn display_name_is_sent_on_first_successful_pat_claim_only() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut values = Vec::new();
        let deadline = Instant::now() + TEST_SERVER_ACCEPT_LIMIT;
        while values.len() < 2 {
            let stream = accept_test_stream_until(&listener, deadline);
            let (path, _, headers, mut stream) = read_http_req_headers(stream);
            if path == "/v1/capacity" {
                assert!(!headers.contains_key("x-pm-display-name-hex"));
                write_http_json(&mut stream, "200 OK", &resource_ack());
                continue;
            }
            assert_eq!(path, "/v1/resource-claim");
            values.push(headers.get("x-pm-display-name-hex").cloned());
            write_http_json(&mut stream, "200 OK", &json!(null));
        }
        values
    });
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_path_buf(), None, None, None);
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    cfg.token = "pmt_test-personal-token".into();
    *cfg.display_name_header.lock().unwrap() =
        Some(encode_display_name_header("  Ada\nLovelace  "));
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    for _ in 0..2 {
        assert_eq!(
            tick(&client, &client, &cfg, &shutdown, false),
            Ok(TickOutcome::Idle)
        );
    }
    assert_eq!(
        join_test_server(server),
        vec![Some("4164614c6f76656c616365".into()), None]
    );
}

#[test]
fn worker_version_header_is_sent_on_capacity_and_resource_claim() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut seen = Vec::new();
        let deadline = Instant::now() + TEST_SERVER_ACCEPT_LIMIT;
        while seen.len() < 2 {
            let stream = accept_test_stream_until(&listener, deadline);
            let (path, _, headers, mut stream) = read_http_req_headers(stream);
            seen.push((path.clone(), headers.get("x-pm-worker-version").cloned()));
            if path == "/v1/capacity" {
                write_http_json(&mut stream, "200 OK", &resource_ack());
            } else {
                assert_eq!(path, "/v1/resource-claim");
                write_http_json(&mut stream, "200 OK", &json!(null));
            }
        }
        seen
    });
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_cfg(dir.path().to_path_buf(), None, None, None);
    cfg.base = reqwest::Url::parse(&format!("http://{addr}/")).unwrap();
    let client = loopback_test_client(Duration::from_secs(5));
    let shutdown = ShutdownControl::new(cfg.drain_timeout, false);
    assert_eq!(
        tick(&client, &client, &cfg, &shutdown, false),
        Ok(TickOutcome::Idle)
    );
    let expected = Some(env!("CARGO_PKG_VERSION").to_owned());
    assert_eq!(
        join_test_server(server),
        vec![
            ("/v1/capacity".into(), expected.clone()),
            ("/v1/resource-claim".into(), expected),
        ]
    );
}

#[test]
fn display_name_normalization_truncates_after_trim_and_marks_empty() {
    assert_eq!(encode_display_name_header(" \u{0007}\tAda \n"), "416461");
    assert_eq!(encode_display_name_header("\u{0007}\u{0008}"), "-");
    assert_eq!(
        encode_display_name_header(&format!("{}x", " ".repeat(80))),
        "78"
    );
    assert_eq!(
        encode_display_name_header(&"é".repeat(65)),
        hex::encode("é".repeat(64))
    );
}

#[test]
fn runner_allowlist_env_fails_closed_on_empty_and_malformed_values() {
    assert_eq!(
        parse_runner_allowlist_env(Err(env::VarError::NotPresent)).unwrap(),
        None
    );
    for bad in ["", "   ", ",", ":", "/bin/sh:", ":/bin/sh", "relative/bin"] {
        assert!(
            matches!(
                parse_runner_allowlist_env(Ok(bad.to_owned())),
                Err(ServiceError::Config(_))
            ),
            "{bad:?}"
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("runner.sh");
    fs::write(&bin, b"#!/bin/sh\nexit 0\n").unwrap();
    let parsed = parse_runner_allowlist_env(Ok(bin.display().to_string()))
        .unwrap()
        .unwrap();
    assert!(parsed.contains(&fs::canonicalize(&bin).unwrap()));
}

#[test]
fn worker_token_file_trims_whitespace_and_rejects_non_regular() {
    let dir = tempfile::tempdir().unwrap();
    let tok_file = dir.path().join("draft_pat");
    let raw = "pmt_0123456789abcdef0123456789abcdef";
    fs::write(&tok_file, format!("  {raw}\r\n")).unwrap();
    assert_eq!(
        load_worker_token_from(None, Some(tok_file.to_string_lossy().into_owned())),
        Ok(raw.to_owned())
    );
    assert!(load_worker_token_from(None, Some(dir.path().to_string_lossy().into_owned())).is_err());
    assert!(load_worker_token_from(None, Some("relative/token".into())).is_err());
    assert!(load_worker_token_from(None, None).is_err());
}

#[test]
fn is_loopback_url_only_matches_loopback_hosts() {
    for url in [
        "http://127.0.0.1:8791/",
        "http://127.0.0.2:8791/",
        "http://[::1]:8791/",
        "http://localhost:8791/",
        "http://LOCALHOST:8791/",
        "http://localhost.:8791/",
    ] {
        let parsed = reqwest::Url::parse(url).unwrap();
        assert!(is_loopback_url(&parsed), "expected loopback for {url}");
    }
    for url in [
        "https://verifier.proofmesh.org/",
        "https://10.0.0.1:8791/",
        "https://example.com/",
    ] {
        let parsed = reqwest::Url::parse(url).unwrap();
        assert!(!is_loopback_url(&parsed), "expected non-loopback for {url}");
    }
}

#[test]
fn resolve_worker_id_enforces_pat_derivation_and_static_requirement() {
    let pat = "pmt_0123456789abcdef0123456789abcdef";
    let digest = hex::encode(Sha256::digest(pat.as_bytes()));
    let expected = format!("draft-{}", &digest[..12]);

    // PAT with unset CLI/env derives deterministic draft-<12hex>.
    assert_eq!(resolve_worker_id(pat, None, None), Ok(expected.clone()));
    // PAT with matching explicit CLI or env succeeds.
    assert_eq!(
        resolve_worker_id(pat, Some(expected.clone()), None),
        Ok(expected.clone())
    );
    assert_eq!(
        resolve_worker_id(pat, None, Some(expected.clone())),
        Ok(expected)
    );
    // PAT with mismatched explicit CLI or env fails fast with Config error (exit 2).
    assert!(matches!(
        resolve_worker_id(pat, Some("draft-000000000000".into()), None),
        Err(ServiceError::Config(_))
    ));
    assert!(matches!(
        resolve_worker_id(pat, None, Some("stale-worker-id".into())),
        Err(ServiceError::Config(_))
    ));

    // Static token requires explicit valid worker_id.
    let static_tok = "static-worker-token-0123456789abcdef";
    assert!(matches!(
        resolve_worker_id(static_tok, None, None),
        Err(ServiceError::Config(_))
    ));
    assert_eq!(
        resolve_worker_id(static_tok, Some("core-1".into()), None),
        Ok("core-1".into())
    );
    assert!(matches!(
        resolve_worker_id(static_tok, Some("../bad id".into()), None),
        Err(ServiceError::Config(_))
    ));
}
