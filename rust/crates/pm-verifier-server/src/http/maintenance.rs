use super::*;

/// Use the queue transaction clock. A failed save leaves the original state
/// intact and the next tick will retry. Wake waiters only after commit.
pub async fn recover_stalled_jobs(cfg: &App) -> Result<(), ApiError> {
    let changed = run_blocking(cfg.clone(), |c| {
        c.queue.transact_maybe(|q| {
            let changed = q.recover_dispatch(now(), c.max_queue_wait_secs)?;
            Ok((changed, changed))
        })
    })
    .await?;
    if changed {
        cfg.notify_trusted.notify_waiters();
    }
    Ok(())
}

pub async fn prune_settled_queue_entries(cfg: &App) {
    let c = cfg.clone();
    let _ = run_blocking(c, move |cfg| {
        let t = now();
        cfg.queue.transact_maybe_then(
            |q| {
                let removed = q.prune_completed(t, cfg.retention_secs, cfg.max_retained_jobs);
                let live_payloads: BTreeSet<String> = q
                    .jobs
                    .values()
                    .filter(|j| matches!(j.state, JobState::Queued | JobState::Leased))
                    .map(|j| j.request.request_id.clone())
                    .collect();
                let live_receipts: BTreeSet<String> = q.receipts.keys().cloned().collect();
                let changed = !removed.is_empty();
                if !changed {
                    // Safe to GC crash orphans immediately under FileLockGuard when queue.json is unchanged.
                    cfg.payloads.gc_orphans(&live_payloads);
                    cfg.runner_payloads.gc_orphans(&live_payloads);
                    cfg.signer.gc_orphans(&live_receipts);
                }
                Ok(((removed, live_payloads, live_receipts), changed))
            },
            |(removed, live_payloads, live_receipts)| {
                cleanup_pruned(cfg, removed, None);
                cfg.payloads.gc_orphans(live_payloads);
                cfg.runner_payloads.gc_orphans(live_payloads);
                cfg.signer.gc_orphans(live_receipts);
            },
        )?;
        Ok(())
    })
    .await;
}
