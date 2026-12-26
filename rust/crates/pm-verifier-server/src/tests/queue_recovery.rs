use super::*;

#[tokio::test]
async fn prune_settled_queue_entries_sweeps_orphan_sidecars() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, Some("k1"));
    let router = build_router(cfg.clone());

    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue-lean",
        Some(HOST_TOKEN),
        Some(sample_lean_payload(
            "gc-live-job",
            "lean4:l1",
            "theorem goal : True := by trivial\n",
            false,
            None,
        )),
    )
    .await;
    assert_eq!(code, Code::OK);

    let payload_dir = td.path().join("lean_payloads");
    let receipt_dir = td.path().join("signed_receipts");
    std::fs::create_dir_all(&receipt_dir).unwrap();
    let orphan_payload = payload_dir.join(format!(
        "{}.json",
        hex::encode(Sha256::digest(b"orphan-payload-id"))
    ));
    let orphan_receipt = receipt_dir.join(format!(
        "{}.json",
        hex::encode(Sha256::digest(b"orphan-receipt-id"))
    ));
    let live_payload = payload_dir.join(format!(
        "{}.json",
        hex::encode(Sha256::digest(b"gc-live-job"))
    ));
    std::fs::write(&orphan_payload, b"{}").unwrap();
    std::fs::write(&orphan_receipt, b"{}").unwrap();
    assert!(live_payload.is_file());

    prune_settled_queue_entries(&cfg).await;

    assert!(
        !orphan_payload.exists(),
        "orphan payload sidecar must be swept"
    );
    assert!(
        !orphan_receipt.exists(),
        "orphan receipt sidecar must be swept"
    );
    assert!(
        live_payload.is_file(),
        "live job payload sidecar must be preserved"
    );
}

#[tokio::test]
async fn maintenance_settles_last_expiry_and_unstaffed_jobs_without_a_claim() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    cfg.queue
        .transact(|q| {
            q.enqueue(serde_json::from_value(sample_job("last-lease", 'a')).unwrap())?;
            assert_eq!(q.max_attempts, 3);
            for t in [100, 105, 110] {
                let lease = q.claim("gone", &[], t, 5)?.unwrap();
                q.enable_resources(&lease, "small")?;
            }
            q.enqueue_for_dispatch(
                serde_json::from_value(sample_job("unstaffed", 'b')).unwrap(),
                Default::default(),
                110,
                5,
            )?;
            Ok(())
        })
        .unwrap();

    crate::http::recover_stalled_jobs(&cfg).await.unwrap();
    let saved = std::fs::read(td.path().join("queue.json")).unwrap();
    crate::http::recover_stalled_jobs(&cfg).await.unwrap();
    assert_eq!(saved, std::fs::read(td.path().join("queue.json")).unwrap());
    prune_settled_queue_entries(&cfg).await;
    for (id, attempts) in [("last-lease", 3), ("unstaffed", 0)] {
        let (code, _, status) = send_json(
            &router,
            Method::POST,
            "/v1/status",
            Some(HOST_TOKEN),
            Some(json!({"request_id": id})),
        )
        .await;
        assert_eq!(code, Code::OK);
        assert_eq!(status["state"], "exhausted");
        assert_eq!(status["attempts"], attempts);
        assert!(status["signed"].is_null());
        if id == "unstaffed" {
            assert_eq!(status["scheduling"]["reason"], "queue_wait_timeout");
            assert!(status["scheduling"]["timed_out_at"].is_u64());
        }
    }
    let (code, _, stats) =
        send_json(&router, Method::GET, "/v1/stats", Some(HOST_TOKEN), None).await;
    assert_eq!(code, Code::OK);
    assert_eq!(stats["queued_trusted_jobs"], 0);
    assert_eq!(stats["leased_jobs"], 0);
    cfg.queue
        .read(|q| {
            let job = &q.jobs["last-lease"];
            assert!(job.active_lease.is_none());
            assert_eq!(job.attempt_history.len(), 3);
            assert!(job
                .attempt_history
                .iter()
                .all(|a| a.detail.as_deref() == Some("lease_expired")));
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn formal_http_enqueue_sets_an_absolute_dispatch_deadline() {
    let td = tempfile::tempdir().unwrap();
    let mut cfg = static_test_app(td.path(), KEY_V1, None);
    Arc::get_mut(&mut cfg).unwrap().max_queue_wait_secs = 60;
    let router = build_router(cfg.clone());
    for (uri, body) in [
        ("/v1/enqueue", sample_job("plain", 'a')),
        (
            "/v1/enqueue-lean",
            sample_lean_payload(
                "lean",
                "lean4:l1",
                "theorem goal : True := by trivial\n",
                false,
                None,
            ),
        ),
    ] {
        let (code, _, _) =
            send_json(&router, Method::POST, uri, Some(HOST_TOKEN), Some(body)).await;
        assert_eq!(code, Code::OK);
    }
    cfg.queue
        .read(|q| {
            let mut simulated = q.clone();
            assert!(simulated.recover_dispatch(q.last_clock + 60, 999)?);
            for id in ["plain", "lean"] {
                assert_eq!(
                    simulated.status(id)?.dispatch_timeout_at,
                    Some(q.last_clock + 60)
                );
            }
            Ok(())
        })
        .unwrap();
}
