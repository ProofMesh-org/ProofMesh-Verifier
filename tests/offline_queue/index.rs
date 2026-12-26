use super::*;

#[cfg(unix)]
#[test]
fn equal_length_replacement_with_restored_mtime_invalidates_the_index() {
    let dir = TempDir::new("index-replace");
    let store = QueueStore::in_state_dir(&dir.path);
    let replace = |id: &str| {
        let mut state = QueueState::default();
        state.enqueue(sample_request(id, "lean4:l1")).unwrap();
        let tmp = dir.path.join("new.json");
        fs::write(&tmp, serde_json::to_vec(&state).unwrap()).unwrap();
        fs::File::options()
            .write(true)
            .open(&tmp)
            .unwrap()
            .set_modified(UNIX_EPOCH + std::time::Duration::from_secs(10))
            .unwrap();
        fs::rename(tmp, store.queue_path()).unwrap();
        fs::metadata(store.queue_path()).unwrap()
    };
    let old = replace("alpha");
    assert_eq!(
        store.read_status("alpha", Ok).unwrap().state,
        JobState::Queued
    );
    let new = replace("bravo");
    assert_eq!(old.len(), new.len());
    assert_eq!(old.modified().unwrap(), new.modified().unwrap());
    assert!(matches!(
        store.read_status("alpha", Ok),
        Err(QueueError::UnknownJob(_))
    ));
    assert_eq!(
        store.read_status("bravo", Ok).unwrap().request.request_id,
        "bravo"
    );

    // In-place damage, removal and recreation must not resurrect old IDs.
    fs::write(store.queue_path(), b"{").unwrap();
    assert!(matches!(
        store.active_count_for_worker("worker", || 0),
        Err(QueueError::CorruptState(_))
    ));
    fs::remove_file(store.queue_path()).unwrap();
    assert!(matches!(
        store.read_status("bravo", Ok),
        Err(QueueError::UnknownJob(_))
    ));
    assert!(!store.claim_may_change(0));
    replace("again");
    assert!(store.claim_may_change(0));
}

#[test]
fn aborted_or_noop_mutations_do_not_publish_speculative_results() {
    let dir = TempDir::new("index-rollback");
    let store = QueueStore::in_state_dir(&dir.path);
    store
        .transact(|q| q.enqueue(sample_request("committed", "lean4:l1")))
        .unwrap();
    let reader = store.clone();
    store
        .transact_maybe(|q| {
            q.claim("w", &[], 10, 30)?;
            Ok(((), false))
        })
        .unwrap();
    assert_eq!(reader.active_count_for_worker("w", || 11).unwrap(), 0);
    assert!(matches!(
        store.transact(|q| {
            q.jobs.clear();
            q.schema_version = 0;
            Ok(())
        }),
        Err(QueueError::CorruptState(_))
    ));
    assert_eq!(
        reader.read_status("committed", Ok).unwrap().state,
        JobState::Queued
    );
    assert!(reader.claim_may_change(11));
}
