use super::{capability_backend, json, QuarantineStore, WorkerRegistry};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};

impl WorkerRegistry {
    #[allow(clippy::too_many_arguments)]
    pub fn build_stats_json(
        &mut self,
        now: u64,
        cap: &str,
        environment: &str,
        lane_name: Option<&str>,
        is_l1_pool: bool,
        canary_interval: u64,
        trusted_queued: u64,
        trusted_leased: u64,
        trusted_active_by_worker: &HashMap<String, u64>,
        draft_queued: u64,
        draft_leased: u64,
        draft_active_by_worker: &HashMap<String, u64>,
        quarantine: &QuarantineStore,
        max_queued_wait_ms: Option<u64>,
    ) -> Value {
        self.reap(now);
        let mut workers_json = Vec::new();
        let mut online_workers = 0u64;
        let mut trusted_workers = 0u64;
        let mut draft_workers = 0u64;
        let mut quarantined_workers = 0u64;
        let mut busy_slots = 0u64;
        let mut available_slots = 0u64;
        let mut available_trusted_slots = 0u64;
        let mut available_draft_slots = 0u64;
        let mut total_slots = 0u64;
        let mut max_concurrency = 0u64;
        let mut seen_ids = BTreeSet::new();
        let empty_modules: BTreeSet<String> = BTreeSet::new();
        let backend = capability_backend(cap);

        for (wid, w) in &self.workers {
            seen_ids.insert(wid.clone());
            let q_rec = quarantine.get_for_identity(wid, w.member_id.as_deref());
            let quarantined = q_rec.is_some();
            let online = !quarantined && w.is_online(now);
            let degraded = !quarantined && w.is_chronically_degraded();
            let cooling = !quarantined && w.is_cooling(now);
            let probing = !quarantined
                && !w.is_static
                && (!w.ready
                    || (w.trusted && !w.trusted_ready)
                    || (canary_interval > 0 && !w.canary_verified));
            let capacity_reported = w.capacity_config_id.is_some();
            let max_slots = w.max_slots();
            max_concurrency = max_concurrency.max(u64::from(max_slots));
            let resource_slots = w.admission_slots(now);
            let ready = !quarantined && !degraded && !cooling && !probing && resource_slots > 0;
            let trusted_dispatch = online && ready && w.trusted;

            let active_jobs = w.active_jobs_for_worker(
                trusted_active_by_worker.get(wid).copied().unwrap_or(0),
                draft_active_by_worker.get(wid).copied().unwrap_or(0),
            );

            let spare = if ready && online && !w.dispatch_blocked(now, canary_interval) {
                u64::from(resource_slots).saturating_sub(active_jobs)
            } else {
                0
            };
            // Trusted work and L1 drafts share the same spare slots.
            let trusted_free = if trusted_dispatch { spare } else { 0 };
            let draft_free = if is_l1_pool { spare } else { 0 };
            let available = trusted_free.max(draft_free);
            available_slots += available;
            available_trusted_slots += trusted_free;
            available_draft_slots += draft_free;

            if quarantined {
                quarantined_workers += 1;
            } else if online {
                online_workers += 1;
                if w.trusted {
                    trusted_workers += 1;
                } else {
                    draft_workers += 1;
                }
                if ready {
                    total_slots += u64::from(max_slots);
                    busy_slots += active_jobs.min(u64::from(max_slots));
                }
            }

            let status = if quarantined {
                "QUARANTINED"
            } else if !online {
                "OFFLINE"
            } else if probing {
                "PROBING"
            } else {
                "ONLINE"
            };
            let health_status = if quarantined {
                "QUARANTINED"
            } else if !online {
                "OFFLINE"
            } else if degraded {
                "DEGRADED"
            } else if cooling {
                "COOLDOWN"
            } else if probing {
                "STARTING"
            } else {
                "HEALTHY"
            };

            let effective_kinds: Vec<&str> = if quarantined || !online || !ready {
                Vec::new()
            } else if is_l1_pool {
                if capacity_reported && !w.capacity_mathlib {
                    if trusted_dispatch {
                        vec!["L1"]
                    } else {
                        Vec::new()
                    }
                } else if trusted_dispatch {
                    vec!["L1", "L1_MATHLIB"]
                } else {
                    vec!["L1_MATHLIB"]
                }
            } else if let Some(name) = lane_name {
                vec![name]
            } else {
                Vec::new()
            };

            let mut row = json!({
                "worker_id": wid,
                "member_id": w.member_id,
                "display_name": w.display_name,
                "worker_version": w.worker_version,
                "backend": backend,
                "auth_kind": if w.is_static { "static" } else { "pat" },
                "status": status,
                "health_status": health_status,
                "ready": ready && online,
                "probe_pending": probing && online,
                "trusted": w.trusted && !quarantined,
                "trusted_dispatch": trusted_dispatch,
                "participant_shared_drafts": is_l1_pool && !quarantined,
                "capability": cap,
                "environment_id": environment,
                "active_jobs": active_jobs,
                "max_concurrency": max_slots,
                "total_slots": max_slots,
                "busy_slots": active_jobs.min(u64::from(max_slots)),
                "available_slots": available,
                "available_trusted_slots": trusted_free,
                "available_draft_slots": draft_free,
                "capacity_reason": if capacity_reported && w.capacity_expires_at > now { w.capacity_reason.as_deref() } else if capacity_reported { Some("capacity_expired") } else { None },
                "capacity_expires_at": capacity_reported.then_some(w.capacity_expires_at),
                "config_id": w.capacity_config_id,
                "mathlib": capacity_reported.then_some(w.capacity_mathlib),
                "verified_modules": if trusted_dispatch { &w.verified_modules } else { &empty_modules },
                "jobs_completed": w.jobs_completed,
                "jobs_failed": w.jobs_failed,
                "verification_checks": w.verification_checks,
                "environment_faults": w.environment_faults,
                "degraded_reason": degraded.then_some("CHRONIC_ENV_FAULTS"),
                "peak_rss_mb": w.last_peak_rss_mb,
                "max_peak_rss_mb": w.max_peak_rss_mb,
                "canary_passed": w.canary_passed,
                "canary_failed": w.canary_failed,
                "cooldown_until": cooling.then_some(w.cooldown_until),
                "cooldown_reason": cooling.then_some("ENV_FAULT"),
                "quarantined": quarantined,
                "quarantine_reason": q_rec.as_ref().map(|r| r.reason.as_str()),
                "last_seen": w.last_seen,
            });
            row["last_draft_plan_at"] = json!(w.last_draft_plan_at);
            row["draft_plan_active"] = json!(w.compat.is_some());
            if let Some(tres) = w.capacity_tres.filter(|_| w.has_live_capacity(now)) {
                row["tres"] = json!(tres);
            }
            if !effective_kinds.is_empty() {
                row["effective_kinds"] = json!(effective_kinds);
            }
            workers_json.push(row);
        }

        // Surface persisted quarantined workers even after a server restart before
        // they attempt to reconnect.
        for rec in quarantine.all() {
            if seen_ids.contains(&rec.worker_id) {
                continue;
            }
            quarantined_workers += 1;
            workers_json.push(json!({
                "worker_id": rec.worker_id,
                "member_id": rec.member_id,
                "display_name": Value::Null,
                "worker_version": Value::Null,
                "last_draft_plan_at": Value::Null,
                "draft_plan_active": false,
                "backend": backend,
                "auth_kind": "pat",
                "status": "QUARANTINED",
                "health_status": "QUARANTINED",
                "ready": false,
                "probe_pending": false,
                "trusted": false,
                "trusted_dispatch": false,
                "participant_shared_drafts": false,
                "capability": cap,
                "environment_id": environment,
                "active_jobs": 0,
                "max_concurrency": 1,
                "total_slots": 1,
                "busy_slots": 0,
                "available_slots": 0,
                "available_trusted_slots": 0,
                "available_draft_slots": 0,
                "jobs_completed": 0,
                "jobs_failed": 0,
                "verification_checks": 0,
                "environment_faults": 0,
                "canary_passed": 0,
                "canary_failed": 1,
                "cooldown_until": Value::Null,
                "cooldown_reason": Value::Null,
                "quarantined": true,
                "quarantine_reason": rec.reason,
                "verified_modules": [],
                "last_seen": rec.detected_at,
            }));
        }

        workers_json.sort_by(|a, b| a["worker_id"].as_str().cmp(&b["worker_id"].as_str()));
        let queued_total = trusted_queued.saturating_add(draft_queued);
        let leased_total = trusted_leased.saturating_add(draft_leased);
        let mut payload = json!({
            "scheduler": {
                "fairshare_tracked_submitters": self.scheduler.tracked_submitters(),
                "backfill_dispatches": self.scheduler.backfill_dispatches,
                "backfill_reservations": self.scheduler.backfill_reservations,
                "affinity_hits": self.scheduler.affinity_hits,
                "draft_headroom_deferrals": self.scheduler.draft_headroom_deferrals,
                "trusted_reserved_slots": self.scheduler.trusted_reserved_slots,
                "resource_limit_early_stops": self.scheduler.resource_limit_early_stops,
                "resource_limit_tier_skips": self.scheduler.resource_limit_tier_skips,
            },
            "draft_plan_requests": self.draft_plan_requests,
            "online_workers": online_workers,
            "total_workers": workers_json.len() as u64,
            "trusted_workers": trusted_workers,
            "draft_workers": draft_workers,
            "quarantined_workers": quarantined_workers,
            "busy_slots": busy_slots,
            "available_slots": available_slots,
            "available_trusted_slots": available_trusted_slots,
            "available_draft_slots": available_draft_slots,
            "total_slots": total_slots,
            "max_concurrency": max_concurrency,
            "queued_jobs": queued_total,
            "queued_trusted_jobs": trusted_queued,
            "queued_draft_jobs": draft_queued,
            "leased_jobs": leased_total,
            "workers": workers_json,
        });
        self.telemetry.merge_into_stats(
            &mut payload,
            queued_total,
            leased_total,
            max_queued_wait_ms,
        );
        payload
    }
}
