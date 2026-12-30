use super::*;
use std::fs;

fn sample_record(worker_id: &str, member_id: Option<&str>) -> QuarantineRecord {
    QuarantineRecord {
        worker_id: worker_id.into(),
        member_id: member_id.map(str::to_owned),
        reason: "CANARY_FALSE_PASS".into(),
        canary_kind: "sorry_injection".into(),
        sample_request_id: format!("pmjob-{worker_id}"),
        detected_at: 1_700_000_000,
    }
}

#[test]
fn quarantine_persists_across_restart_indexes_members_and_supports_unquarantine() {
    let td = tempfile::tempdir().unwrap();
    let store = QuarantineStore::load(td.path()).unwrap();
    assert!(!store.is_quarantined("draft-deadbeef0001"));

    store
        .quarantine(sample_record("draft-deadbeef0001", Some("Mallory")), true)
        .unwrap();
    assert!(store.is_quarantined("draft-deadbeef0001"));
    assert!(store.is_identity_quarantined("draft-sibling00002", Some("mallory")));
    assert!(!store.is_identity_quarantined("draft-alice0000001", Some("alice")));
    assert_eq!(store.pending_callback_count(), 1);

    let reloaded = QuarantineStore::load(td.path()).unwrap();
    assert!(reloaded.is_quarantined("draft-deadbeef0001"));
    assert!(reloaded.is_identity_quarantined("draft-sibling00002", Some("MALLORY")));
    assert_eq!(reloaded.count(), 1);
    assert_eq!(reloaded.pending_callback_count(), 1);
    assert_eq!(
        reloaded
            .get("draft-deadbeef0001")
            .unwrap()
            .member_id
            .as_deref(),
        Some("Mallory")
    );
    assert_eq!(
        reloaded
            .get_for_identity("draft-sibling00002", Some("mallory"))
            .unwrap()
            .worker_id,
        "draft-deadbeef0001"
    );

    let res = reloaded
        .unquarantine(Some("draft-deadbeef0001"), None, false)
        .unwrap();
    assert_eq!(res.removed_workers, vec!["draft-deadbeef0001".to_owned()]);
    assert_eq!(res.remaining_member_workers, 0);
    assert!(!reloaded.is_quarantined("draft-deadbeef0001"));
    assert!(!reloaded.is_identity_quarantined("draft-sibling00002", Some("mallory")));
    assert_eq!(reloaded.pending_callback_count(), 0);

    let reloaded2 = QuarantineStore::load(td.path()).unwrap();
    assert!(!reloaded2.is_quarantined("draft-deadbeef0001"));
    assert_eq!(reloaded2.pending_callback_count(), 0);
}

#[test]
fn multi_record_unquarantine_tracks_remaining_siblings_and_clears_all() {
    let td = tempfile::tempdir().unwrap();
    let store = QuarantineStore::load(td.path()).unwrap();
    store
        .quarantine(sample_record("draft-m1", Some("mallory")), true)
        .unwrap();
    store
        .quarantine(sample_record("draft-m2", Some("Mallory")), true)
        .unwrap();

    // Removing only one worker keeps sibling & member_index active and reports remaining=1.
    let partial = store.unquarantine(Some("draft-m1"), None, false).unwrap();
    assert_eq!(partial.removed_workers, vec!["draft-m1".to_owned()]);
    assert_eq!(partial.remaining_member_workers, 1);
    assert!(store.is_identity_quarantined("draft-m3", Some("mallory")));

    // Re-add and remove all_member_workers at once.
    store
        .quarantine(sample_record("draft-m1", Some("mallory")), true)
        .unwrap();
    let full = store.unquarantine(Some("draft-m1"), None, true).unwrap();
    assert_eq!(
        full.removed_workers,
        vec!["draft-m1".to_owned(), "draft-m2".to_owned()]
    );
    assert_eq!(full.remaining_member_workers, 0);
    assert!(!store.is_identity_quarantined("draft-m3", Some("mallory")));
}

#[test]
fn disk_write_error_fails_closed_without_rolling_back_in_memory_quarantine() {
    let td = tempfile::tempdir().unwrap();
    let blocked = td.path().join("blocked-state-dir");
    // Occupy the parent path with a regular file so atomic_write_bytes fails
    // even when running as root and even with 0o700 dir auto-creation.
    fs::write(&blocked, b"not-a-directory").unwrap();
    let store = QuarantineStore {
        path: blocked.join("quarantined.json"),
        state: Mutex::new(QuarantineState::default()),
        callback_notify: Arc::new(Notify::new()),
        worker_started: AtomicBool::new(false),
    };
    let err = store.quarantine(sample_record("draft-faildisk", Some("eve")), true);
    assert!(err.is_err());
    // Fail-closed: worker & member MUST remain quarantined in memory!
    assert!(store.is_quarantined("draft-faildisk"));
    assert!(store.is_identity_quarantined("draft-eve-2", Some("eve")));
    assert_eq!(store.pending_callback_count(), 1);
    assert!(store.has_pending_work());

    // Unquarantine must ALSO fail closed when disk write fails.
    assert!(store
        .unquarantine(Some("draft-faildisk"), None, true)
        .is_err());
    assert!(store.is_quarantined("draft-faildisk"));

    // Once the directory becomes writable, a retry flush creates it (0o700)
    // and persists quarantined.json (0o600) cleanly.
    fs::remove_file(&blocked).unwrap();
    {
        let mut guard = store.state.lock().unwrap();
        QuarantineStore::flush_locked(&store.path, &mut guard).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::metadata(&blocked).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&store.path).unwrap().mode() & 0o777, 0o600);
    }
    let reloaded = QuarantineStore::load(&blocked).unwrap();
    assert!(reloaded.is_quarantined("draft-faildisk"));
    assert!(reloaded.is_identity_quarantined("draft-eve-2", Some("eve")));
    assert_eq!(reloaded.pending_callback_count(), 1);
}
