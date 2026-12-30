use super::*;
use std::sync::Barrier;
use std::time::Duration;

const CLIENTS: usize = 12;

fn contend<T: Send>(dir: &TempDir, operation: impl Fn(QueueStore, usize) -> T + Sync) -> Vec<T> {
    let path = QueueStore::in_state_dir(&dir.path).lock_path().to_owned();
    fs::write(&path, "pid=4294967295\n").unwrap();
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(60))
        .unwrap();
    let start = Barrier::new(CLIENTS);
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..CLIENTS)
            .map(|i| {
                let store = QueueStore::in_state_dir(&dir.path);
                let start = &start;
                let operation = &operation;
                scope.spawn(move || {
                    start.wait();
                    operation(store, i)
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect()
    })
}

#[test]
fn concurrent_enqueues_preserve_every_commit_with_a_legacy_lock() {
    for _ in 0..10 {
        let dir = TempDir::new("concurrent-enqueue");
        contend(&dir, |store, i| {
            store
                .transact(|q| q.enqueue(sample_request(&format!("job-{i}"), "lean4:l1")))
                .unwrap();
        });
        QueueStore::in_state_dir(&dir.path)
            .read(|q| {
                assert_eq!(q.jobs.len(), CLIENTS);
                for i in 0..CLIENTS {
                    assert_eq!(q.status(&format!("job-{i}"))?.state, JobState::Queued);
                }
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn concurrent_claims_grant_only_one_lease_with_a_legacy_lock() {
    for _ in 0..10 {
        let dir = TempDir::new("concurrent-claim");
        QueueStore::in_state_dir(&dir.path)
            .transact(|q| q.enqueue(sample_request("only", "lean4:l1")))
            .unwrap();
        let grants: Vec<_> = contend(&dir, |store, i| {
            store
                .transact(|q| q.claim(&format!("worker-{i}"), &[], 100, 60))
                .unwrap()
        })
        .into_iter()
        .flatten()
        .collect();
        assert_eq!(grants.len(), 1);
        let status = QueueStore::in_state_dir(&dir.path)
            .read(|q| q.status("only"))
            .unwrap();
        assert_eq!(status.active_lease.as_ref(), grants.first());
        assert_eq!(status.attempts, 1);
    }
}
