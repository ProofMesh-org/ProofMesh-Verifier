use super::*;

/// Use the queue transaction clock. A failed save leaves the original state
/// intact and the next tick will retry. Wake waiters only after commit.
pub async fn recover_stalled_jobs(cfg: &App) -> Result<(), ApiError> {
    let changed = run_blocking(cfg.clone(), |c| {
        let (changed, _) = c.queue.transact_maybe_then(
            |q| {
                let changed = q.recover_dispatch(now(), c.max_queue_wait_secs)?;
                if !changed {
                    return Ok(((false, vec![]), false));
                }
                let exhausted: Vec<_> = q
                    .jobs
                    .iter()
                    .filter(|(_, j)| j.state == JobState::Exhausted)
                    .map(|(id, _)| id.clone())
                    .collect();
                Ok(((changed, exhausted), changed))
            },
            |(_, exhausted)| c.registry.lock().unwrap().forget_exhausted(exhausted),
        )?;
        Ok(changed)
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
                let removed = q.prune_completed_with_grace(
                    t,
                    cfg.retention_secs,
                    cfg.max_retained_jobs,
                    cfg.min_query_grace_secs,
                );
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
