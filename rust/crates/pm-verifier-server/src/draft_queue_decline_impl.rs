impl DraftQueue {
    pub fn decline(
        &mut self,
        request_id: &str,
        lease_id: &str,
        worker_id: &str,
        now: u64,
        permanent: bool,
    ) -> Result<(), ApiError> {
        self.reap(now);
        let replay_key = (request_id.to_owned(), worker_id.to_owned());
        if self
            .declined
            .get(&replay_key)
            .is_some_and(|(declined_lease, expires)| declined_lease == lease_id && *expires > now)
        {
            return Ok(());
        }
        let active = self
            .active
            .get(request_id)
            .ok_or_else(|| ApiError::new(Code::CONFLICT, "stale_lease"))?;
        if active.lease.lease_id != lease_id
            || active.lease.worker_id != worker_id
            || active.lease.expires_at <= now
            || active.started
            || active.config_id.is_none()
        {
            return Err(ApiError::new(Code::CONFLICT, "stale_lease"));
        }
        let active = self.active.remove(request_id).unwrap();
        let mut job = active.job;
        let mut settle_detail: Option<&'static str> = None;
        if permanent {
            let count = job
                .permanent_workers
                .get(worker_id)
                .map_or(1, |old| old.count + 1);
            let decline = PermanentDecline {
                config_id: active.config_id.expect("validated resource lease"),
                count,
            };
            if insert_bounded(&mut job.permanent_workers, worker_id.to_owned(), decline) {
                job.attempts = job.attempts.saturating_sub(1);
            } else {
                settle_detail = Some("no compatible verifier worker available");
            }
        } else {
            let next_temporary_declines = job.temporary_declines.saturating_add(1);
            insert_bounded(
                &mut job.retry_after,
                worker_id.to_owned(),
                now.saturating_add(SAME_WORKER_RETRY_GRACE_SECS),
            );
            if next_temporary_declines >= MAX_TEMPORARY_DECLINES_PER_ATTEMPT {
                job.temporary_declines = 0;
                if job.recovery.is_some() || job.attempts >= DRAFT_MAX_ATTEMPTS {
                    settle_detail = Some("draft temporary decline budget exhausted");
                }
            } else {
                job.temporary_declines = next_temporary_declines;
                job.attempts = job.attempts.saturating_sub(1);
            }
        }
        if let Some(detail) = settle_detail {
            self.deferred_resource_failures += 1;
            if let Some(recovery) = &job.recovery {
                job.attempts = recovery.receipt.attempt;
                self.settled.record_receipt(
                    &job,
                    recovery.receipt.worker_id.clone(),
                    &recovery.receipt,
                    now,
                );
            } else {
                self.settled.record(
                    &job,
                    worker_id.to_owned(),
                    Outcome::InfraFault,
                    Some(FailureClass::ResourceLimit),
                    Some(detail.into()),
                    None,
                    None,
                    now,
                );
            }
        } else {
            self.pending.push_front(job);
        }
        let expires_at = now.saturating_add(DRAFT_TTL_SECS);
        self.declined
            .insert(replay_key.clone(), (lease_id.to_owned(), expires_at));
        while self.declined.len() > MAX_DRAFT_DECLINED_TOMBSTONES {
            let Some(oldest_key) = self
                .declined
                .iter()
                .filter(|(key, _)| *key != &replay_key)
                .min_by_key(|(_, (_, expires))| *expires)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.declined.remove(&oldest_key);
        }
        Ok(())
    }
}
