#[test]
fn protocol_roundtrip_and_handshake_gates() {
    let req = VerifyRequest {
        request_id: 7,
        source: "theorem demo : True := trivial\n".into(),
        memory_mb: 8192,
        threads: 1,
        timeout_ms: 30_000,
        output_bytes: 65_536,
        readonly_stdin: true,
    };
    let encoded = encode_verify_request(&req);
    assert!(encoded.ends_with('\n'));
    assert!(encoded.contains("\"request_id\":7"));
    assert!(encoded.contains("\"schema\":1"));

    let pin = BaselinePin {
        expected_lean_version: "4.36.0".into(),
        lean_toolchain: "leanprover/lean4:v4.36.0".into(),
        lake_manifest_sha256: "b".repeat(64),
        project_revision: "c".repeat(40),
        prewarm_imports: vec!["Mathlib".into()],
    };
    let ready_json = format!(
        r#"{{"schema":1,"type":"ready","lean_version":"4.36.0","lean_toolchain":"leanprover/lean4:v4.36.0","lake_manifest_sha256":"{}","project_revision":"{}","prewarm_imports":["Mathlib"],"parent_pid":4242,"parent_threads":1}}"#,
        pin.lake_manifest_sha256, pin.project_revision
    );
    let banner = parse_ready_banner(&ready_json).unwrap();
    validate_ready_banner(&banner, &pin).unwrap();

    // Gate 1: multi-threaded warmup parent MUST be rejected before fork().
    let mut bad_threads = banner.clone();
    bad_threads.parent_threads = 4;
    assert!(validate_ready_banner(&bad_threads, &pin).is_err());

    // Gate 5: version / manifest / revision drift MUST be rejected.
    let mut bad_ver = banner.clone();
    bad_ver.lean_version = "4.35.0".into();
    assert!(validate_ready_banner(&bad_ver, &pin).is_err());

    let resp_json = r#"{"schema":1,"type":"result","request_id":7,"status":"exited","exit_code":0,"signal":null,"diagnostic":"'demo' depends on axioms: [propext]\nProofMeshSelfcheckLean:4.36.0\n","elapsed_ms":164,"peak_rss_kb":77414,"child_isolated":true}"#;
    let resp = parse_verify_response(resp_json).unwrap();
    assert_eq!(resp.status, ResponseStatus::Exited);
    assert_eq!(resp.peak_rss_kb, Some(77_414));
    assert!(resp.child_isolated);
}
