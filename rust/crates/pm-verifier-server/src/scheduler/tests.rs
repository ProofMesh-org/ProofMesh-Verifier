use super::*;
use pm_verifier_contract::protocol::ExecutionLease;

mod resource_retry;

fn demand(cpu_millis: u64, mem_mib: u64, est_duration_secs: u64) -> JobTresDemand {
    JobTresDemand {
        cpu_millis,
        mem_mib,
        est_duration_secs,
    }
}

fn budget(cpu: u64, available: u64, mem: u64, free_mem: u64, max_slots: u8) -> TresBudget {
    TresBudget::new(
        WorkerTres {
            cpu_millis_total: cpu,
            cpu_millis_available: available,
            mem_mib_total: mem,
            mem_mib_available: free_mem,
        },
        max_slots,
        "lean4:l1",
        None,
    )
}

#[test]
fn only_single_slot_subcore_workers_scale_implicit_cpu() {
    for (cpu, slots, expected) in [(1, 1, 1), (999, 1, 999), (500, 2, 1000), (1500, 1, 1000)] {
        let budget = budget(cpu, cpu, 16384, 16384, slots);
        let implicit = budget.estimate("lean4:l1", false, false, 600, None);
        assert_eq!(implicit, demand(expected, 1024, 60));
        let explicit = demand(1000, 1024, 60);
        assert_eq!(
            budget.estimate("lean4:l1", false, false, 600, Some(explicit)),
            explicit
        );
    }
    let mut budget = budget(500, 500, 16384, 16384, 1);
    let implicit = budget.estimate("lean4:l1", false, false, 600, None);
    budget.charge(&lease(0, 120), implicit, &BTreeSet::new());
    assert_eq!(budget.free().0, 0);
    assert_eq!(budget.releases, [(60, demand(500, 1024, 60))]);
}

#[test]
fn subcore_retry_keeps_larger_hints_and_heavy_minimums() {
    let budget = budget(500, 500, 16384, 16384, 1);
    for (hint, expected) in [(250, 500), (500, 500), (1500, 1500)] {
        let retry = budget.estimate("lean4:l1", false, true, 600, Some(demand(hint, 1024, 60)));
        assert_eq!(retry, demand(expected, 12288, 300));
        assert_eq!(budget.fits_total(retry), hint <= 500);
    }
}

#[test]
fn estimates_distinguish_modules_heavy_lanes_and_resource_retries() {
    let budget = budget(4000, 4000, 16384, 16384, 4);
    for cap in ["lean4:l1", "lean4:l1-draft"] {
        assert_eq!(
            budget.estimate(cap, false, false, 600, None),
            demand(1000, 1024, 60)
        );
        assert_eq!(
            budget.estimate(cap, true, false, 600, None),
            demand(1000, 6144, 180)
        );
        assert_eq!(
            budget.estimate(cap, false, true, 600, Some(demand(1000, 1024, 60))),
            demand(1000, 12288, 300)
        );
    }
    for cap in ["lean4:l2", "lean4:l1-glue"] {
        assert_eq!(
            budget.estimate(cap, false, false, 120, None),
            demand(1000, 12288, 120)
        );
    }
}

fn lease(acquired_at: u64, expires_at: u64) -> ExecutionLease {
    ExecutionLease {
        lease_id: "lease-0000000000000001".into(),
        worker_id: "w".into(),
        request_id: "r".into(),
        epoch: 1,
        attempt: 1,
        acquired_at,
        expires_at,
    }
}

#[test]
fn backfill_respects_acquisition_time_after_renewal_and_inclusive_boundary() {
    for expiry in [400, 900] {
        let mut budget = budget(4000, 3000, 16384, 8192, 4);
        budget.charge(
            &lease(100, expiry),
            demand(2000, 8192, 180),
            &BTreeSet::new(),
        );
        assert_eq!(budget.free(), (2000, 8192));
        let jobs = [
            (1, "long", demand(1000, 1024, 180)),
            (0, "head", demand(1000, 12288, 300)),
            (2, "short", demand(1000, 1024, 30)),
        ];
        for (now, expected) in [
            (190, Some("short")),
            (250, Some("short")),
            (251, None),
            (300, None),
        ] {
            let choice = budget.select(now, None, jobs.into_iter(), |_, t| t);
            assert_eq!(choice.reserved, Some(280));
            assert_eq!(choice.selected, expected);
        }
    }
}

#[test]
fn post_report_grants_debit_both_reported_dimensions() {
    let mut budget = budget(6000, 4000, 36864, 27392, 4);
    let init = lease(0, 120);
    let mut burst = lease(0, 120); // Same-second grants need distinct identities.
    burst.lease_id = "lease-0000000000000002".into();
    let grants = BTreeSet::from([burst.lease_id.clone()]);
    budget.charge(&init, demand(1000, 1024, 60), &grants);
    assert_eq!(budget.free(), (4000, 27392));
    let task = demand(2500, 14336, 90);
    budget.charge(&burst, task, &grants);
    assert_eq!(budget.free(), (1500, 13056));
    assert!(!budget.fits_free(task));
    assert!(!budget.fits_free(demand(1000, 14336, 90)));
    assert!(!budget.fits_free(demand(2500, 1024, 90)));
}

#[test]
fn trusted_deadline_stays_at_ninety_when_a_draft_changes_the_forecast() {
    let mut budget = budget(8000, 3000, 16384, 14336, 4);
    let head = demand(6000, 1024, 120);
    let grants = BTreeSet::new();
    budget.charge(&lease(0, 120), demand(3000, 1024, 90), &grants);
    budget.charge(&lease(0, 120), demand(2000, 1024, 120), &grants);
    let held = TrustedReservation {
        request_id: "head".into(),
        until: budget.reserve(head),
    };
    assert_eq!(held.until, 90);
    budget.charge(&lease(1, 121), demand(1000, 1024, 30), &grants);
    budget.report.cpu_millis_available = 1000;
    assert_eq!(budget.reserve(head), 120);
    let deadline = |id, now, forecast| TrustedReservation::deadline(Some(&held), id, now, forecast);
    let choice = budget.select(2, None, [(0, "head", head)].into_iter(), |id, t| {
        deadline(id, 2, t)
    });
    assert_eq!(choice.reserved, Some(90));
    let draft = budget.select(
        2,
        choice.reserved,
        [(0, "long", demand(1000, 1024, 100))].into_iter(),
        |_, t| t,
    );
    assert!(draft.selected.is_none());
    assert_eq!(deadline("head", 2, 60), 60);
    assert_eq!(deadline("new-head", 2, 120), 120);
    assert_eq!(deadline("head", 90, 120), 120);
}

#[test]
fn reserve_waits_for_both_dimensions_and_skips_impossible_heads() {
    let mut budget = budget(4000, 1000, 8192, 4096, 4);
    budget.charge(&lease(100, 300), demand(2000, 1024, 180), &BTreeSet::new());
    budget.charge(&lease(100, 160), demand(1000, 3072, 120), &BTreeSet::new());
    assert_eq!(budget.reserve(demand(2000, 6144, 120)), 160);
    assert_eq!(budget.reserve(demand(3000, 6144, 120)), 280);
    let choice = budget.select(
        100,
        None,
        [
            (0, "ram", demand(1000, 12288, 300)),
            (1, "cpu", demand(5000, 1024, 30)),
            (2, "init", demand(1000, 1024, 60)),
        ]
        .into_iter(),
        |_, t| t,
    );
    assert_eq!(choice.selected, Some("init"));
    assert_eq!(choice.reserved, None);
}

#[test]
fn usage_halves_and_live_slots_are_counted_separately() {
    let mut scheduler = Scheduler::default();
    scheduler.dispatched(Some("Alice"), 10);
    let mut active = Active::default();
    active.add(Some("ALICE"));
    assert_eq!(
        scheduler.score(10, 10, Some("alice"), &active, 0, false),
        666
    );
    let idle = Active::default();
    assert_eq!(
        scheduler.score(10, 10, Some("ALICE"), &idle, 0, false),
        1000
    );
    assert_eq!(
        scheduler.score(160, 160, Some("alice"), &idle, 0, false),
        1171
    );
    assert_eq!(
        scheduler.score(310, 310, Some("alice"), &idle, 0, false),
        1333
    );
    assert_eq!(
        scheduler.score(u64::MAX, u64::MAX, Some("alice"), &idle, 0, false),
        2000
    );
    scheduler.dispatched(None, 10);
    scheduler.dispatched(Some("ANONYMOUS"), 10);
    assert_eq!(scheduler.tracked_submitters(), 2);
    assert_eq!(scheduler.score(10, 11, None, &idle, 0, true), 1166);
}

#[test]
fn aging_beats_affinity_and_fairshare_then_saturated_jobs_tie() {
    let mut scheduler = Scheduler::default();
    let mut active = Active::default();
    for _ in 0..50 {
        scheduler.dispatched(Some("busy"), 100);
        active.add(Some("busy"));
    }
    let heavy = |now| scheduler.score(now, 100, Some("busy"), &active, 0, false);
    let warm = |now, created| scheduler.score(now, created, Some("quiet"), &active, 800, true);
    assert!(heavy(100) < warm(100, 100));
    assert!(heavy(440) > warm(440, 440));
    assert!(heavy(700) > warm(700, 101));
    assert_eq!(heavy(701), warm(701, 101));
}

#[test]
fn usage_evicts_oldest_and_cache_is_lru_with_linear_expiry() {
    let mut scheduler = Scheduler::default();
    for i in 0..=MAX_SUBMITTERS {
        scheduler.dispatched(Some(&i.to_string()), i as u64);
    }
    assert_eq!(scheduler.tracked_submitters(), MAX_SUBMITTERS);
    assert!(!scheduler.usage.contains_key("0"));
    let key = |i| {
        Arc::new(AffinityKey {
            mathlib: true,
            modules: BTreeSet::from([format!("Mathlib.M{i}")]),
            target: None,
        })
    };
    let mut cache = Affinity::default();
    for i in 0..CACHE_SIZE {
        cache.record(key(i), 1);
    }
    cache.record(key(0), 2);
    cache.record(key(CACHE_SIZE), 3);
    assert_eq!(cache.0.len(), CACHE_SIZE);
    assert_eq!(cache.bonus(&key(1), 3), 0);
    let overlap = AffinityKey {
        mathlib: true,
        modules: BTreeSet::from(["Mathlib.M0".into(), "Mathlib.Other".into()]),
        target: Some("Goal".into()),
    };
    assert_eq!(cache.bonus(&overlap, 2), 800);
    assert_eq!(cache.bonus(&overlap, 302), 400);
    assert_eq!(cache.bonus(&overlap, 602), 0);
    cache.record(key(1), 603);
    assert_eq!(cache.0.len(), 1);
}

#[test]
fn reservation_is_bounded_by_reported_slots() {
    assert_eq!(draft_cap(0, 1, true), 0);
    assert_eq!(draft_cap(1, 1, true), 1);
    assert_eq!(draft_cap(4, u64::MAX, true), 1);
    assert_eq!(draft_cap(4, 2, true), 2);
    assert_eq!(draft_cap(4, 0, true), 4);
    assert_eq!(draft_cap(4, 2, false), 4);
}
