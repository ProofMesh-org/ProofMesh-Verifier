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
        if permanent {
            job.attempts = job.attempts.saturating_sub(1);
        }
        if let Some(count) = job.decline_counts.get_mut(worker_id) {
            *count = count.saturating_add(1);
        } else if job.decline_counts.len() < MAX_TRACKED_WORKERS_PER_DRAFT {
            job.decline_counts.insert(worker_id.to_owned(), 1);
        }
        let mut settle = false;
        if permanent {
            insert_bounded(
                &mut job.permanent_workers,
                worker_id.to_owned(),
                active.config_id.unwrap_or_default(),
            );
        } else {
            let next_temporary_declines = job.temporary_declines.saturating_add(1);
            insert_bounded(
                &mut job.retry_after,
                worker_id.to_owned(),
                now.saturating_add(SAME_WORKER_RETRY_GRACE_SECS),
            );
            if next_temporary_declines >= MAX_TEMPORARY_DECLINES_PER_ATTEMPT {
                job.temporary_declines = 0;
                if job.attempts.saturating_add(1) >= DRAFT_MAX_ATTEMPTS {
                    job.attempts = DRAFT_MAX_ATTEMPTS;
                    settle = true;
                }
            } else {
                job.temporary_declines = next_temporary_declines;
                job.attempts = job.attempts.saturating_sub(1);
            }
        }
        if settle {
            self.settled.record(
                job,
                worker_id.to_owned(),
                Outcome::InfraFault,
                Some(FailureClass::ResourceLimit),
                Some("draft temporary decline budget exhausted".into()),
                None,
                None,
                now,
            );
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
