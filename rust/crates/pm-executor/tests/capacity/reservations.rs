#[test]
fn ledger_atomically_guards_last_slot_and_releases_once() {
    use std::sync::{Arc, Barrier};
    let ledger = ReservationLedger::new(ResourceBudget {
        cpu_millis: 1000,
        memory_bytes: 8 * GIB,
        slots: 1,
    });
    let barrier = Arc::new(Barrier::new(3));
    let mut joins = Vec::new();
    for _ in 0..2 {
        let ledger = ledger.clone();
        let barrier = barrier.clone();
        joins.push(std::thread::spawn(move || {
            barrier.wait();
            ledger.try_reserve(
                ResourceNeed {
                    cpu_millis: 500,
                    memory_bytes: 2 * GIB,
                },
                Some(4 * GIB),
            )
        }));
    }
    barrier.wait();
    let results: Vec<_> = joins.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(ledger.used().2, 1);
    drop(results);
    assert_eq!(ledger.used(), (0, 0, 0));
    assert!(matches!(
        ledger.try_reserve(
            ResourceNeed {
                cpu_millis: 500,
                memory_bytes: 2 * GIB
            },
            Some(3 * GIB - 1)
        ),
        Err(AdmissionError::DynamicMemory)
    ));
}

#[test]
fn ledger_checks_cpu_memory_and_slot_count_under_one_lock() {
    let ledger = ReservationLedger::new(ResourceBudget {
        cpu_millis: 1500,
        memory_bytes: 8 * GIB,
        slots: 2,
    });
    let first = ledger
        .try_reserve(
            ResourceNeed {
                cpu_millis: 1000,
                memory_bytes: 3 * GIB,
            },
            Some(8 * GIB),
        )
        .unwrap();
    assert!(matches!(
        ledger.try_reserve(
            ResourceNeed {
                cpu_millis: 600,
                memory_bytes: GIB
            },
            Some(8 * GIB)
        ),
        Err(AdmissionError::Cpu)
    ));
    let second = ledger
        .try_reserve(
            ResourceNeed {
                cpu_millis: 500,
                memory_bytes: 4 * GIB,
            },
            Some(8 * GIB),
        )
        .unwrap();
    assert!(matches!(
        ledger.try_reserve(
            ResourceNeed {
                cpu_millis: 1,
                memory_bytes: GIB
            },
            Some(8 * GIB)
        ),
        Err(AdmissionError::NoSlots)
    ));
    drop(first);
    drop(second);
    assert_eq!(ledger.available_slots(), 2);
}

#[test]
fn ledger_handles_4_8_16_32_gib_budgets_and_external_downgrade() {
    for gib in [4, 8, 16, 32] {
        let ledger = ReservationLedger::new(ResourceBudget {
            cpu_millis: 4000,
            memory_bytes: gib * GIB,
            slots: 1,
        });
        let need_bytes = (gib / 2) * GIB;
        let reservation = ledger
            .try_reserve(
                ResourceNeed {
                    cpu_millis: 1000,
                    memory_bytes: need_bytes,
                },
                Some(gib * GIB),
            )
            .unwrap();
        assert_eq!(ledger.remaining_memory_bytes(), gib * GIB - need_bytes);
        drop(reservation);
        assert_eq!(ledger.available_slots(), 1);
    }
    let ledger = ReservationLedger::new(ResourceBudget {
        cpu_millis: 4000,
        memory_bytes: 16 * GIB,
        slots: 2,
    });
    let held = ledger
        .try_reserve(
            ResourceNeed {
                cpu_millis: 1000,
                memory_bytes: 6 * GIB,
            },
            Some(12 * GIB),
        )
        .unwrap();
    ledger.update_budget(ResourceBudget {
        cpu_millis: 500,
        memory_bytes: 4 * GIB,
        slots: 1,
    });
    assert_eq!(ledger.available_slots(), 0);
    assert!(matches!(
        ledger.try_reserve(
            ResourceNeed {
                cpu_millis: 100,
                memory_bytes: GIB
            },
            Some(8 * GIB)
        ),
        Err(AdmissionError::NoSlots)
    ));
    drop(held);
    assert_eq!(ledger.used(), (0, 0, 0));
}

#[test]
fn adjustment_deducts_only_unrealized_commitments() {
    let ledger = ReservationLedger::new(ResourceBudget {
        cpu_millis: 2000,
        memory_bytes: 16 * GIB,
        slots: 2,
    });
    let need = |gib| ResourceNeed {
        cpu_millis: 500,
        memory_bytes: gib * GIB,
    };
    let mut a = ledger.try_reserve(need(5), Some(10 * GIB)).unwrap();
    a.fulfill_bytes(4 * GIB).unwrap();
    let b = ledger.try_reserve(need(2), Some(4 * GIB)).unwrap();
    a.adjust(need(6), Some(5 * GIB)).unwrap();
    assert_eq!(
        a.adjust(need(7), Some(5 * GIB)),
        Err(AdmissionError::DynamicMemory)
    );
    assert_eq!(ledger.used(), (1000, 8 * GIB, 2));
    drop((a, b));
}

#[test]
fn personal_slot_includes_resident_and_process_overhead() {
    for gib in [8u64, 16] {
        let (heap, threads) = pm_executor::settings::Options::default()
            .with_preset("node")
            .unwrap()
            .slot(&format!("{gib}g"), 1, None)
            .unwrap();
        let need = pm_executor::resources::lean_need(threads, heap, 1000);
        assert!(need.memory_bytes + GIB < gib * GIB);
        if gib == 16 {
            assert!(heap >= 8192);
        }
    }
}

#[test]
fn displaced_poll_keeps_its_slot_and_must_reacquire_before_start() {
    let ledger = ReservationLedger::new(ResourceBudget {
        cpu_millis: 2000,
        memory_bytes: 8 * GIB,
        slots: 2,
    });
    let minimum = ResourceNeed {
        cpu_millis: 1000,
        memory_bytes: GIB,
    };
    let full = ResourceNeed {
        cpu_millis: 2000,
        memory_bytes: 7 * GIB,
    };
    let mut job = ledger.try_reserve(minimum, Some(8 * GIB)).unwrap();
    let mut peer = ledger.try_reserve(minimum, Some(8 * GIB)).unwrap();
    peer.set_waiting_for_claim(true);
    assert_eq!(
        job.adjust(full, Some(7 * GIB)),
        Err(AdmissionError::DynamicMemory)
    );
    assert_eq!(ledger.used(), (2000, 2 * GIB, 2));
    job.adjust(full, Some(8 * GIB)).unwrap();
    assert_eq!(ledger.used(), (2000, 7 * GIB, 2));
    peer.set_waiting_for_claim(false);
    assert_eq!(
        peer.adjust(minimum, Some(8 * GIB)),
        Err(AdmissionError::Cpu)
    );
    assert_eq!(ledger.used(), (2000, 7 * GIB, 2));
    drop(job);
    peer.adjust(minimum, Some(8 * GIB)).unwrap();
    assert_eq!(ledger.used(), (1000, GIB, 1));
}
