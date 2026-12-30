use super::*;

fn runner_app(path: &Path) -> App {
    static_scoped_test_app(path, "lab725:holdout-check", "runner-v1")
}

#[tokio::test]
async fn runner_memory_waits_for_release_without_decline_or_backoff() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = runner_app(dir.path());
    Arc::get_mut(&mut cfg).unwrap().max_queue_wait_secs = 25;
    let router = build_router(cfg.clone());
    two_cpu_runner(&router).await;
    submit_sized_runner(&router, "small", 1.0, 4096).await;
    let active = claim(&router).await;
    start(&router, WORKER_TOKEN, &active).await;
    submit_sized_runner(&router, "large", 1.0, 30720).await;

    // Even a stale full-capacity report must account for the active lease.
    assert!(claim(&router).await.is_null());
    let mut busy = capacity(2000, 32768);
    busy["max_slots"] = json!(2);
    busy["available_slots"] = json!(2);
    busy["mathlib"] = json!(false);
    busy["tres"]["cpu_millis_available"] = json!(1000);
    busy["tres"]["mem_mib_available"] = json!(28416);
    post_ok(&router, WORKER_TOKEN, "/v1/capacity", Some(busy)).await;
    assert!(claim(&router).await.is_null());
    cfg.queue
        .read(|q| {
            let job = &q.jobs["large"];
            assert_eq!(job.runner_mem_mib, Some(30720));
            assert_eq!(job.state, pm_verifier_contract::queue::JobState::Queued);
            assert_eq!(job.attempts, 0);
            assert!(job.resource_eligible("worker-1", Some("config-1"), crate::http::now()));
            Ok(())
        })
        .unwrap();
    assert_eq!(
        cfg.registry.lock().unwrap().workers["worker-1"]
            .trusted_reservation
            .as_ref()
            .unwrap()
            .request_id,
        "large"
    );
    complete(&router, WORKER_TOKEN, &active, false).await;
    two_cpu_runner(&router).await;
    let next = claim(&router).await;
    assert_eq!(next["request"]["request_id"], "large");
    assert_eq!(next["lease"]["attempt"], 1);
}

#[tokio::test]
async fn runner_sampled_ledger_prevents_a_decline_inside_the_dispatch_window() {
    use pm_executor::capacity::{AdmissionError, ReservationLedger, ResourceBudget, ResourceNeed};
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = runner_app(dir.path());
    Arc::get_mut(&mut cfg).unwrap().max_queue_wait_secs = 25;
    let router = build_router(cfg.clone());
    let ledger = ReservationLedger::new(ResourceBudget {
        cpu_millis: 2000,
        memory_bytes: 32 << 30,
        slots: 2,
    });
    let report = async |available| {
        let (budget, free) = ledger.dispatch_capacity_with_memory(available);
        let mut body = capacity(budget.cpu_millis, budget.memory_bytes >> 20);
        body["available_slots"] = json!(budget.slots);
        body["max_slots"] = json!(budget.slots);
        body["mathlib"] = json!(false);
        body["tres"]["cpu_millis_available"] = json!(free.cpu_millis);
        body["tres"]["mem_mib_available"] = json!(free.memory_bytes >> 20);
        post_ok(&router, WORKER_TOKEN, "/v1/capacity", Some(body)).await;
    };
    report(32 << 30).await;
    submit_sized_runner(&router, "running", 1.0, 4096).await;
    let active = claim(&router).await;
    let hold = ledger
        .try_reserve(
            ResourceNeed {
                cpu_millis: 1000,
                memory_bytes: 4352 << 20,
            },
            Some(32 << 30),
        )
        .unwrap();
    start(&router, WORKER_TOKEN, &active).await;

    let sample = 29 << 30;
    let need = ResourceNeed {
        cpu_millis: 1000,
        memory_bytes: (26 << 30) + (256 << 20),
    };
    assert!(matches!(
        ledger.try_reserve(need, Some(sample)),
        Err(AdmissionError::DynamicMemory)
    ));
    submit_sized_runner(&router, "waiting", 1.0, 26 * 1024).await;
    report(sample).await;
    assert!(claim(&router).await.is_null());
    cfg.queue
        .read(|q| {
            let job = &q.jobs["waiting"];
            assert_eq!(job.attempts, 0);
            assert!(job.resource_eligible("worker-1", Some("config-1"), crate::http::now()));
            Ok(())
        })
        .unwrap();

    drop(hold);
    complete(&router, WORKER_TOKEN, &active, false).await;
    report(32 << 30).await;
    let next = claim(&router).await;
    assert_eq!(next["request"]["request_id"], "waiting");
    assert_eq!(next["lease"]["attempt"], 1);
    assert!(ledger.try_reserve(need, Some(32 << 30)).is_ok());
}

#[tokio::test]
async fn runner_headroom_is_capped_and_safety_margin_is_shared() {
    // Two 15.5 GiB limits plus one shared GiB fit exactly only when the
    // per-process ceiling clips the 256 MiB VM headroom for both grants.
    let ceiling = 15872_u64;
    for (limit, expected) in [(ceiling - 1, 0), (32768, 1), (ceiling, 2)] {
        let dir = tempfile::tempdir().unwrap();
        let router = build_router(runner_app(dir.path()));
        let bytes = (limit << 20).to_string();
        let (code, _, _) = send_req(
            &router,
            Method::POST,
            "/v1/capacity",
            Some(WORKER_TOKEN),
            &[("x-pm-runner-max-mem-bytes", &bytes)],
            Some(capacity(2000, 32768)),
        )
        .await;
        assert_eq!(code, Code::OK);
        submit_sized_runner(&router, "a", 1.0, ceiling).await;
        submit_sized_runner(&router, "b", 1.0, ceiling).await;
        let jobs = [claim(&router).await, claim(&router).await];
        assert_eq!(jobs.iter().filter(|job| !job.is_null()).count(), expected);
    }
}

#[tokio::test]
async fn runner_startup_restores_legacy_limits_from_live_sidecars_without_replay() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = runner_app(dir.path());
    let router = build_router(cfg.clone());
    two_cpu_runner(&router).await;
    submit_sized_runner(&router, "active", 1.0, 4096).await;
    let active = claim(&router).await;
    start(&router, WORKER_TOKEN, &active).await;
    submit_sized_runner(&router, "wide", 2.0, 256).await;
    submit_sized_runner(&router, "large", 1.0, 30720).await;
    cfg.queue
        .transact(|q| {
            for job in q.jobs.values_mut() {
                job.runner_cpu_millis = None;
                job.runner_mem_mib = None;
            }
            Ok(())
        })
        .unwrap();
    drop(router);
    drop(cfg);

    let cfg = runner_app(dir.path());
    crate::config::restore_queue_metadata(
        &cfg.queue,
        &cfg.payloads,
        &cfg.runner_payloads,
        &cfg.signer,
        &mut cfg.registry.lock().unwrap(),
    )
    .unwrap();
    // Reopen from disk to ensure the repair was committed.
    drop(cfg);
    let cfg = runner_app(dir.path());
    cfg.queue
        .read(|q| {
            for (id, cpu, mem) in [
                ("active", 1000, 4096),
                ("wide", 2000, 256),
                ("large", 1000, 30720),
            ] {
                let job = &q.jobs[id];
                assert_eq!(
                    (job.runner_cpu_millis, job.runner_mem_mib),
                    (Some(cpu), Some(mem))
                );
            }
            Ok(())
        })
        .unwrap();
    let router = build_router(cfg);
    two_cpu_runner(&router).await;
    assert!(claim(&router).await.is_null());
    complete(&router, WORKER_TOKEN, &active, false).await;
    assert!(!claim(&router).await.is_null());
}

#[tokio::test]
async fn runner_replay_checks_limits_before_replacing_a_missing_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = runner_app(dir.path());
    let router = build_router(cfg.clone());
    submit_sized_runner(&router, "replay", 1.0, 4096).await;
    let request = cfg
        .queue
        .read(|q| Ok(q.jobs["replay"].request.clone()))
        .unwrap();
    let payload = cfg.runner_payloads.load(&request).unwrap().unwrap();
    cfg.runner_payloads.remove("replay");
    cfg.queue
        .transact(|q| {
            q.jobs.get_mut("replay").unwrap().runner_mem_mib = Some(2048);
            Ok(())
        })
        .unwrap();
    let (code, _, _) = send_json(
        &router,
        Method::POST,
        "/v1/enqueue-runner",
        Some(HOST_TOKEN),
        Some(json!(payload)),
    )
    .await;
    assert_eq!(code, Code::INTERNAL_SERVER_ERROR);
    assert!(cfg.runner_payloads.load(&request).unwrap().is_none());
}
