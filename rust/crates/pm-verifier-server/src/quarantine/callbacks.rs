use super::{QuarantineRecord, QuarantineStore};
use serde_json::json;
use std::{
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::sync::Notify;

const CALLBACK_INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const CALLBACK_MAX_BACKOFF: Duration = Duration::from_secs(60);

impl QuarantineStore {
    /// Retry any dirty disk flush and attempt to deliver all pending loopback
    /// Host quarantine notifications. Deletes an entry only upon HTTP `2xx`.
    /// Returns `true` when disk is clean and no pending callbacks remain.
    pub async fn deliver_pending_callbacks_once(
        &self,
        http: &reqwest::Client,
        host_url: &str,
        callback_token: &str,
    ) -> bool {
        let (mut any_failed, pending) = {
            let mut guard = self.state.lock().unwrap();
            let mut flush_failed = false;
            if guard.dirty {
                if let Err(err) = Self::flush_locked(&self.path, &mut guard) {
                    eprintln!("pm-verifier-server: retry flush quarantined.json failed: {err}");
                    flush_failed = true;
                }
            }
            let list: Vec<(String, QuarantineRecord)> = guard
                .pending_host_callbacks
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            (flush_failed, list)
        };

        if pending.is_empty() {
            return !any_failed && !self.has_pending_work();
        }

        let url = format!(
            "{}/internal/verifiers/quarantine",
            host_url.trim_end_matches('/')
        );
        for (wid, record) in pending {
            let body = json!({
                "worker_id": record.worker_id,
                "member_id": record.member_id,
                "reason": record.reason,
                "canary_kind": record.canary_kind,
                "sample_request_id": record.sample_request_id,
                "detected_at": record.detected_at,
            });
            match http
                .post(&url)
                .bearer_auth(callback_token)
                .json(&body)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    let mut guard = self.state.lock().unwrap();
                    if guard.pending_host_callbacks.get(&wid) == Some(&record) {
                        guard.pending_host_callbacks.remove(&wid);
                        if let Err(err) = Self::flush_locked(&self.path, &mut guard) {
                            eprintln!(
                                "pm-verifier-server: flush quarantined.json after callback ack failed: {err}"
                            );
                            guard.dirty = true;
                            any_failed = true;
                        }
                    }
                }
                Ok(resp) => {
                    eprintln!(
                        "pm-verifier-server: host quarantine callback returned HTTP {} for worker_id={wid}; will retry",
                        resp.status().as_u16()
                    );
                    any_failed = true;
                }
                Err(_) => {
                    eprintln!(
                        "pm-verifier-server: host quarantine callback transport error for worker_id={wid}; will retry"
                    );
                    any_failed = true;
                }
            }
        }
        !any_failed && !self.has_pending_work()
    }
}

/// Durable background worker that drains `pending_host_callbacks` and retries
/// dirty `quarantined.json` flushes with exponential backoff (`1s..=60s`)
/// across transient errors, `503 host_maintenance`, and server restarts.
pub fn spawn_host_quarantine_worker(
    cfg: crate::http::App,
    http: reqwest::Client,
    host_url: String,
    callback_token: String,
    shutdown: Arc<Notify>,
) {
    cfg.quarantine.worker_started.store(true, Ordering::Release);
    tokio::spawn(async move {
        let mut backoff = CALLBACK_INITIAL_BACKOFF;
        loop {
            if cfg.shutting_down.load(Ordering::Acquire) {
                break;
            }
            let all_done = cfg
                .quarantine
                .deliver_pending_callbacks_once(&http, &host_url, &callback_token)
                .await;
            if all_done {
                backoff = CALLBACK_INITIAL_BACKOFF;
                let notified = cfg.quarantine.callback_notify.notified();
                let stopped = shutdown.notified();
                tokio::pin!(notified);
                tokio::pin!(stopped);
                notified.as_mut().enable();
                stopped.as_mut().enable();
                if cfg.shutting_down.load(Ordering::Acquire) {
                    break;
                }
                if !cfg.quarantine.has_pending_work() {
                    tokio::select! {
                        biased;
                        _ = stopped => break,
                        _ = notified => {}
                    }
                }
            } else {
                let notified = cfg.quarantine.callback_notify.notified();
                let stopped = shutdown.notified();
                tokio::pin!(notified);
                tokio::pin!(stopped);
                notified.as_mut().enable();
                stopped.as_mut().enable();
                if cfg.shutting_down.load(Ordering::Acquire) {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = stopped => break,
                    _ = notified => {
                        backoff = CALLBACK_INITIAL_BACKOFF;
                    }
                    _ = tokio::time::sleep(backoff) => {
                        backoff = (backoff * 2).min(CALLBACK_MAX_BACKOFF);
                    }
                }
            }
        }
    });
}

/// Wake the durable Host quarantine callback worker, or run one bounded async
/// delivery pass when no background worker was spawned (e.g. direct-router unit tests).
pub fn trigger_host_quarantine_notify(cfg: &crate::http::App) {
    cfg.quarantine.callback_notify.notify_one();
    if cfg.quarantine.worker_started.load(Ordering::Acquire) {
        return;
    }
    if let (Some(pat_host), Some(cb_token)) =
        (cfg.auth.pat_host(), cfg.host_callback_token.as_ref())
    {
        let app = cfg.clone();
        let http = pat_host.http().clone();
        let host_url = pat_host.host_url().to_owned();
        let token = cb_token.clone();
        tokio::spawn(async move {
            let _ = app
                .quarantine
                .deliver_pending_callbacks_once(&http, &host_url, &token)
                .await;
        });
    }
}
