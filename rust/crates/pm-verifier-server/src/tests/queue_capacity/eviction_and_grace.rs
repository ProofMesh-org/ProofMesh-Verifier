#[tokio::test]
async fn full_history_evicts_past_grace_by_finish_time_then_id_and_reloads() {
    let td = tempfile::tempdir().unwrap();
    let mut cfg = static_test_app(td.path(), KEY_V1, Some("first"));
    Arc::get_mut(&mut cfg).unwrap().retention_secs = 21_600;
    let router = build_router(cfg.clone());
    let t = crate::http::now();
    let oldest = cfg
        .queue
        .transact(|q| {
            // Opposite enqueue and ID orders. The lexically first jobs finish later.
            complete_job(q, "z-old", t - cfg.min_query_grace_secs - 10)?;
            let oldest = complete_job(q, "y-old", t - cfg.min_query_grace_secs - 10)?;
            complete_job(q, "a-later", t - cfg.min_query_grace_secs)?;
            for n in 3..MAX_QUEUE_JOBS {
                complete_job(q, &format!("a-{n}"), t)?;
            }
            assert_eq!(q.receipts.len(), MAX_QUEUE_RECEIPTS);
            Ok(oldest)
        })
        .unwrap();
    cfg.signer
        .store_overwrite("y-old", &cfg.signer.sign(&oldest).unwrap())
        .unwrap();
    cfg.registry
        .lock()
        .unwrap()
        .record_submitter("y-old", Some("alice"));

    for (digest, expected, field, value) in [
        ('a', Code::OK, "status", "replayed"),
        ('b', Code::CONFLICT, "error", "request_conflict"),
    ] {
        let (code, _, body) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue",
            Some(HOST_TOKEN),
            Some(sample_job("y-old", digest)),
        )
        .await;
        assert_eq!(code, expected, "{body}");
        assert_eq!(body[field], value);
    }
    assert_eq!(capacity_evictions(&router).await, 0);
    assert!(cfg.signer.load("y-old", &oldest).unwrap().is_some());

    let (code, _, body) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(sample_job("new", 'b')),
    )
    .await;
    assert_eq!(code, Code::OK, "{body}");
    assert_eq!(body["status"], "enqueued");
    assert_eq!(capacity_evictions(&router).await, 1);
    assert!(cfg.signer.load("y-old", &oldest).unwrap().is_none());
    assert!(!cfg
        .registry
        .lock()
        .unwrap()
        .submitters
        .contains_key("y-old"));
    for store in [&cfg.queue, &QueueStore::in_state_dir(td.path())] {
        store
            .read(|q| {
                assert_eq!(q.jobs.len(), MAX_QUEUE_JOBS);
                assert_eq!(q.receipts.len(), MAX_QUEUE_RECEIPTS - 1);
                assert!(!q.jobs.contains_key("y-old"));
                assert!(!q.receipts.contains_key("y-old"));
                assert!(q.status("z-old")?.receipt.is_some());
                assert_eq!(q.status("new")?.state, JobState::Queued);
                q.validate_invariants()
            })
            .unwrap();
    }
}

#[tokio::test]
async fn ttl_then_pressure_preserve_active_work_and_fresh_receipts() {
    let td = tempfile::tempdir().unwrap();
    let cfg = static_test_app(td.path(), KEY_V1, None);
    let router = build_router(cfg.clone());
    let t = crate::http::now();
    let lease = cfg
        .queue
        .transact(|q| {
            complete_job(q, "expired", t - cfg.retention_secs)?;
            complete_job(q, "past-grace", t - cfg.min_query_grace_secs)?;
            complete_job(q, "fresh", t)?;
            for n in 3..MAX_QUEUE_JOBS {
                q.enqueue(
                    serde_json::from_value(sample_job(&format!("active-{n}"), 'a')).unwrap(),
                )?;
            }
            Ok(q.claim("worker", &[], t, 600)?.unwrap())
        })
        .unwrap();

    for (id, evictions) in [("one", 0), ("two", 1)] {
        let payload = sample_lean_payload(
            id,
            "lean4:l1",
            "theorem goal : True := by trivial\n",
            false,
            None,
        );
        let (code, _, body) = send_json(
            &router,
            Method::POST,
            "/v1/enqueue-lean",
            Some(HOST_TOKEN),
            Some(payload),
        )
        .await;
        assert_eq!(code, Code::OK, "{body}");
        assert_eq!(capacity_evictions(&router).await, evictions);
        cfg.queue
            .read(|q| {
                assert_eq!(q.jobs.len(), MAX_QUEUE_JOBS);
                assert!(!q.jobs.contains_key("expired"));
                assert!(q.receipts.contains_key("fresh"));
                assert_eq!(q.receipts.contains_key("past-grace"), evictions == 0);
                assert_eq!(q.jobs["active-4"].state, JobState::Queued);
                assert_eq!(q.jobs["active-3"].active_lease.as_ref(), Some(&lease));
                assert_eq!(q.jobs[id].state, JobState::Queued);
                Ok(())
            })
            .unwrap();
    }
    let snapshot = std::fs::read(cfg.queue.queue_path()).unwrap();
    let (code, _, body) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue",
        Some(HOST_TOKEN),
        Some(sample_job("blocked", 'a')),
    )
    .await;
    assert_eq!(code, Code::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "queue_capacity_exceeded");
    assert_eq!(std::fs::read(cfg.queue.queue_path()).unwrap(), snapshot);
    assert_eq!(capacity_evictions(&router).await, 1);
}

#[test]
fn query_grace_is_positive_bounded_and_compatible_with_retention() {
    use crate::parse_min_query_grace;
    assert_eq!(parse_min_query_grace(None, 21_600).unwrap(), 300);
    assert_eq!(parse_min_query_grace(Some("3600"), 0).unwrap(), 3600);
    assert_eq!(parse_min_query_grace(Some("1"), 1).unwrap(), 1);
    assert!(parse_min_query_grace(Some("31"), 30).is_err());
    for bad in ["0", "-1", "3601", "invalid", "18446744073709551616"] {
        assert!(parse_min_query_grace(Some(bad), 21_600).is_err());
    }
}
