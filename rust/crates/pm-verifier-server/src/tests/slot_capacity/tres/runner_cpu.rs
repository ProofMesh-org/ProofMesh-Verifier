#[tokio::test]
async fn runner_cpu_survives_reload_and_charges_simultaneous_grants_before_start() {
    let dir = tempfile::tempdir().unwrap();
    let open = || static_scoped_test_app(dir.path(), "lab725:holdout-check", "runner-v1");
    let router = build_router(open());
    for id in ["first", "second"] {
        submit_runner(&router, id, 2.0).await;
    }
    drop(router);
    let cfg = open();
    let router = build_router(cfg.clone());
    two_cpu_runner(&router).await;
    let (a, b) = tokio::join!(claim(&router), claim(&router));
    assert_ne!(a.is_null(), b.is_null());
    let first = if a.is_null() { b } else { a };
    assert_eq!(first["request"]["request_id"], "first");
    // Even a fresh full-capacity report cannot hide the outstanding lease.
    submit_runner(&router, "third", 0.5001).await;
    two_cpu_runner(&router).await;
    assert!(claim(&router).await.is_null());
    start(&router, WORKER_TOKEN, &first).await;
    complete(&router, WORKER_TOKEN, &first, false).await;
    let second = claim(&router).await;
    assert_eq!(second["request"]["request_id"], "second");
    start(&router, WORKER_TOKEN, &second).await;
    complete(&router, WORKER_TOKEN, &second, false).await;
    cfg.queue
        .read(|q| {
            assert_eq!(q.jobs["third"].runner_cpu_millis, Some(501));
            for id in ["first", "second"] {
                let status = q.status(id)?;
                assert_eq!(status.attempts, 1);
                assert_eq!(
                    status.receipt.unwrap().outcome,
                    pm_verifier_contract::protocol::Outcome::Passed
                );
            }
            Ok(())
        })
        .unwrap();
}

#[tokio::test]
async fn runner_backlog_drains_for_a_two_cpu_head() {
    let dir = tempfile::tempdir().unwrap();
    let router = build_router(static_scoped_test_app(
        dir.path(),
        "lab725:holdout-check",
        "runner-v1",
    ));
    two_cpu_runner(&router).await;
    submit_runner(&router, "active", 1.0).await;
    let active = claim(&router).await;
    start(&router, WORKER_TOKEN, &active).await;
    submit_runner(&router, "a-wide", 2.0).await;
    for id in ["b", "c", "d"] {
        submit_runner(&router, id, 1.0).await;
    }
    // An equal-duration backfill starting in the same second is allowed.
    // Once a second passes, it would push the reserved start back.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(claim(&router).await.is_null());
    complete(&router, WORKER_TOKEN, &active, false).await;
    let wide = claim(&router).await;
    assert_eq!(wide["request"]["request_id"], "a-wide");
    assert_eq!(wide["lease"]["attempt"], 1);
    start(&router, WORKER_TOKEN, &wide).await;
    complete(&router, WORKER_TOKEN, &wide, false).await;
}
