use super::protocol::send_capacity;
use super::{
    compute_capacity_keepalive_interval, parse_capacity_response, remove_tres,
    CapacityScopeHeaders, CapacityTracker, CAPACITY_SEQ_HEADER,
};
use crate::service::retry::Retry;
use crate::service::{
    capacity_url, run_until_force_stop, InterruptibleOp, ServiceConfig, ServiceError,
    ShutdownControl, ShutdownPhase,
};
use reqwest::blocking::Client;
use serde_json::json;
use std::time::{Duration, Instant};

const CAPACITY_KEEPALIVE_RETRY_SECS: u64 = 5;

pub(in crate::service) struct CapacityKeepalive {
    url: reqwest::Url,
    scope: CapacityScopeHeaders,
    tracker: CapacityTracker,
    ttl_secs: u64,
}

impl CapacityKeepalive {
    pub(in crate::service) fn from_cfg(
        cfg: &ServiceConfig,
        ttl_secs: u64,
    ) -> Result<Self, ServiceError> {
        Ok(Self {
            url: capacity_url(cfg)?,
            scope: CapacityScopeHeaders::from_cfg(cfg),
            tracker: cfg.capacity_tracker.clone(),
            ttl_secs,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::service) enum KeepaliveStep {
    Continue,
    ForceStopped,
}

pub(in crate::service) struct CapacityKeepaliveLoop {
    ka: CapacityKeepalive,
    interval: Duration,
    next_due: Option<Instant>,
    retry: Retry,
}

impl CapacityKeepaliveLoop {
    pub(in crate::service) fn new(ka: CapacityKeepalive) -> Self {
        let interval = compute_capacity_keepalive_interval(ka.ttl_secs);
        let base = ka
            .tracker
            .positive_snapshot()
            .map_or_else(Instant::now, |s| s.last_sent);
        Self {
            ka,
            interval,
            next_due: Some(base + interval),
            retry: Retry::default(),
        }
    }

    /// Best-effort capacity keepalive during active execution so long jobs (>90s)
    /// never hit `capacity_expired` even against servers without renew-side capacity
    /// touch or with high `--renew-secs`. NEVER sends positive slots while Draining
    /// or ForceStop, and reuses the snapshot's original `x-pm-capacity-seq` so a
    /// delayed keepalive can never overwrite a newer zero-slot/downgraded report.
    pub(in crate::service) fn maybe_refresh(
        &mut self,
        client: &Client,
        token: &str,
        shutdown: &ShutdownControl,
    ) -> KeepaliveStep {
        if shutdown.phase() != ShutdownPhase::Running
            || self.next_due.is_none_or(|due| Instant::now() < due)
        {
            return KeepaliveStep::Continue;
        }
        let snapshot = self.ka.tracker.positive_snapshot();
        match snapshot {
            None => {
                self.retry = Retry::default();
                self.next_due = Some(Instant::now() + self.interval);
            }
            Some(entry) if entry.last_sent.elapsed() < self.interval => {
                self.retry = Retry::default();
                self.next_due = Some(entry.last_sent + self.interval);
            }
            Some(entry) => {
                let req = self
                    .ka
                    .scope
                    .apply(client.post(self.ka.url.clone()))
                    .header(CAPACITY_SEQ_HEADER, &entry.header_value)
                    .bearer_auth(token);
                let req = self.retry.request(req);
                let tracker = self.ka.tracker.clone();
                let body = entry.body.clone();
                match run_until_force_stop(shutdown, move || {
                    send_capacity(req?, body, tracker, entry.seq).map(|(reply, _)| reply)
                }) {
                    InterruptibleOp::ForceStopped => return KeepaliveStep::ForceStopped,
                    op => {
                        let now_inst = Instant::now();
                        match shutdown.phase() {
                            ShutdownPhase::ForceStop => return KeepaliveStep::ForceStopped,
                            ShutdownPhase::Draining { .. } => {
                                // Drain began while keepalive was in flight. Regardless of
                                // whether the response was Ok, Err, or Disconnected (the
                                // server may have accepted the request before failing the
                                // response), clear positive state and re-assert draining
                                // (0 slots) with a strictly higher seq.
                                let drain_announcement =
                                    self.ka.tracker.begin_announcement(0, None);
                                let mut drain_body = entry.body.clone();
                                remove_tres(&mut drain_body);
                                drain_body["available_slots"] = json!(0);
                                drain_body["reason"] = json!("draining");
                                let drain_req = self
                                    .ka
                                    .scope
                                    .apply(client.post(self.ka.url.clone()))
                                    .header(CAPACITY_SEQ_HEADER, &drain_announcement.header_value)
                                    .bearer_auth(token)
                                    .json(&drain_body);
                                match run_until_force_stop(shutdown, move || {
                                    let resp =
                                        drain_req.send().map_err(|_| ServiceError::Transport)?;
                                    parse_capacity_response(resp)
                                }) {
                                    InterruptibleOp::ForceStopped => {
                                        return KeepaliveStep::ForceStopped;
                                    }
                                    InterruptibleOp::Completed(Ok(_)) => {
                                        shutdown.mark_draining_delivered();
                                    }
                                    InterruptibleOp::Completed(Err(_))
                                    | InterruptibleOp::Disconnected => {
                                        eprintln!(
                                            "verifier service warning: best-effort draining capacity re-assertion failed"
                                        );
                                    }
                                }
                                self.next_due = Some(now_inst + self.interval);
                            }
                            ShutdownPhase::Running => match op {
                                InterruptibleOp::Completed(Ok(reply)) => {
                                    self.ka
                                        .tracker
                                        .refresh_timestamp_if_seq(entry.seq, now_inst);
                                    let updated_iv =
                                        compute_capacity_keepalive_interval(reply.ttl_secs);
                                    self.retry = Retry::default();
                                    self.interval = updated_iv;
                                    self.next_due = Some(now_inst + updated_iv);
                                }
                                failed => {
                                    let err = match failed {
                                        InterruptibleOp::Completed(Err(err)) => err,
                                        _ => ServiceError::Transport,
                                    };
                                    eprintln!("verifier service warning: capacity keepalive failed ({err})");
                                    // Stop optional announcements on authentication
                                    // or protocol rejection for this job.
                                    self.next_due = if err.is_transient() {
                                        let delay = self.retry.delay(
                                            &err,
                                            Duration::from_secs(CAPACITY_KEEPALIVE_RETRY_SECS),
                                        );
                                        now_inst.checked_add(delay)
                                    } else {
                                        None
                                    };
                                }
                            },
                        }
                    }
                }
            }
        }
        KeepaliveStep::Continue
    }
}
