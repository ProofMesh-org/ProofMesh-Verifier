use crate::http::{now, Config};
use pm_verifier_contract::queue::{QueueError, QueueState};
use serde_json::json;

pub(super) struct AdmissionCleanup {
    pruned: Vec<String>,
    evicted: Option<String>,
}

pub(super) fn prune_for_enqueue(
    cfg: &Config,
    q: &mut QueueState,
    request_id: &str,
) -> Result<AdmissionCleanup, QueueError> {
    let t = now();
    let pruned = if q.jobs.len() >= cfg.max_retained_jobs {
        q.prune_completed_with_grace(
            t,
            cfg.retention_secs,
            cfg.max_retained_jobs,
            cfg.min_query_grace_secs,
        )
    } else {
        Vec::new()
    };
    let evicted = q.evict_for_admission(request_id, t, cfg.min_query_grace_secs)?;
    Ok(AdmissionCleanup { pruned, evicted })
}

impl AdmissionCleanup {
    // Called only after queue.json commits, while the queue lock still protects ID reuse.
    pub(super) fn commit(&self, cfg: &Config, new_payload: Option<&str>) {
        cleanup_pruned(cfg, &self.pruned, new_payload);
        if let Some(id) = &self.evicted {
            cleanup_pruned(cfg, std::slice::from_ref(id), None);
            cfg.registry
                .lock()
                .unwrap()
                .telemetry
                .record_capacity_eviction();
            eprintln!(
                "{}",
                json!({
                    "level": "warn",
                    "event": "queue_capacity_eviction",
                    "request_id": id,
                    "retention_secs": cfg.retention_secs,
                })
            );
        }
    }
}

pub(in crate::http) fn cleanup_pruned(cfg: &Config, pruned: &[String], new_payload: Option<&str>) {
    if pruned.is_empty() {
        return;
    }
    let mut reg = cfg.registry.lock().unwrap();
    for rid in pruned {
        cfg.signer.remove(rid);
        reg.remove_submitter(rid);
        reg.telemetry.forget(rid);
        if Some(rid.as_str()) != new_payload {
            cfg.payloads.remove(rid);
            cfg.runner_payloads.remove(rid);
        }
    }
}
