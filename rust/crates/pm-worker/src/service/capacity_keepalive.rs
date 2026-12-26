//! Capacity announcement tracking and best-effort mid-job keepalive scheduling.

use super::{
    capacity_payload, capacity_url, check_status, run_until_force_stop, scoped_request,
    CapacityReply, InterruptibleOp, ServiceConfig, ServiceError, ShutdownControl, ShutdownPhase,
};
use reqwest::blocking::Client;
use serde_json::json;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const CAPACITY_KEEPALIVE_MAX_SECS: u64 = 30;
const CAPACITY_KEEPALIVE_RETRY_SECS: u64 = 5;

#[derive(Clone)]
struct AnnouncedCapacity {
    seq: u64,
    body: serde_json::Value,
    available_slots: u8,
    last_sent: Instant,
}

#[derive(Default)]
struct CapacityTrackerState {
    next_seq: u64,
    last: Option<AnnouncedCapacity>,
}

#[derive(Clone, Default)]
pub(super) struct CapacityTracker(Arc<Mutex<CapacityTrackerState>>);

impl CapacityTracker {
    pub(super) fn record(&self, body: serde_json::Value, available_slots: u8, sent_at: Instant) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let seq = guard.next_seq.wrapping_add(1);
        guard.next_seq = seq;
        guard.last = Some(AnnouncedCapacity {
            seq,
            body,
            available_slots,
            last_sent: sent_at,
        });
    }

    pub(super) fn clear_positive(&self) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let seq = guard.next_seq.wrapping_add(1);
        guard.next_seq = seq;
        if let Some(last) = guard.last.as_mut() {
            last.seq = seq;
            last.available_slots = 0;
        }
    }

    fn refresh_timestamp_if_seq(&self, seq: u64, sent_at: Instant) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = guard.last.as_mut() {
            if last.seq == seq {
                last.last_sent = sent_at;
            }
        }
    }

    fn positive_snapshot(&self) -> Option<AnnouncedCapacity> {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .last
            .as_ref()
            .filter(|entry| entry.available_slots > 0)
            .cloned()
    }
}

#[derive(Clone)]
pub(super) struct CapacityScopeHeaders {
    specialized: Option<(String, String, String)>,
}

impl CapacityScopeHeaders {
    pub(super) fn from_cfg(cfg: &ServiceConfig) -> Self {
        let specialized = cfg.specialized.as_ref().map(|_| {
            (
                cfg.capability.clone().unwrap_or_default(),
                cfg.environment.clone().unwrap_or_default(),
                cfg.worker_id.clone(),
            )
        });
        Self { specialized }
    }

    pub(super) fn apply(
        &self,
        mut req: reqwest::blocking::RequestBuilder,
    ) -> reqwest::blocking::RequestBuilder {
        req = req.header("x-pm-worker-version", env!("CARGO_PKG_VERSION"));
        if let Some((cap, env, worker_id)) = &self.specialized {
            req = req
                .header("x-pm-capability", cap)
                .header("x-pm-environment", env)
                .header("x-pm-worker-id", worker_id);
        } else {
            req = req.header("x-pm-capabilities", "allow-sorry,probe");
        }
        req
    }
}

pub(super) struct CapacityKeepalive {
    url: reqwest::Url,
    scope: CapacityScopeHeaders,
    tracker: CapacityTracker,
    ttl_secs: u64,
}

impl CapacityKeepalive {
    pub(super) fn from_cfg(cfg: &ServiceConfig, ttl_secs: u64) -> Result<Self, ServiceError> {
        Ok(Self {
            url: capacity_url(cfg)?,
            scope: CapacityScopeHeaders::from_cfg(cfg),
            tracker: cfg.capacity_tracker.clone(),
            ttl_secs,
        })
    }
}

pub(super) fn compute_capacity_keepalive_interval(ttl_secs: u64) -> Duration {
    if ttl_secs <= 1 {
        return Duration::from_millis(500);
    }
    let secs = (ttl_secs / 3)
        .clamp(1, CAPACITY_KEEPALIVE_MAX_SECS)
        .min(ttl_secs / 2);
    Duration::from_secs(secs)
}

/// Announces the current local service capacity. This request is also the
/// protocol negotiation: an old server cannot safely receive a claim because
/// it may dispatch a probe or honeypot whose timeout changes worker readiness.
pub(super) fn announce_capacity(
    client: &Client,
    cfg: &ServiceConfig,
    available_slots: u8,
    reason: &str,
    shutdown: &ShutdownControl,
) -> Result<Option<CapacityReply>, ServiceError> {
    let body = capacity_payload(cfg, available_slots, reason);
    let clamped_slots = body["available_slots"].as_u64().unwrap_or(0) as u8;
    if clamped_slots == 0 {
        cfg.capacity_tracker.clear_positive();
    }
    let req = scoped_request(client.post(capacity_url(cfg)?), cfg)
        .bearer_auth(&cfg.token)
        .json(&body);
    let recorded_body = body.clone();
    match run_until_force_stop(shutdown, move || {
        let response = req.send().map_err(|_| ServiceError::Transport)?;
        parse_capacity_response(response)
    }) {
        InterruptibleOp::Completed(Ok(reply)) => {
            cfg.capacity_tracker
                .record(recorded_body, clamped_slots, Instant::now());
            Ok(Some(reply))
        }
        InterruptibleOp::Completed(Err(err)) => Err(err),
        InterruptibleOp::ForceStopped => Ok(None),
        InterruptibleOp::Disconnected => Err(ServiceError::Transport),
    }
}

pub(super) fn parse_capacity_response(
    response: reqwest::blocking::Response,
) -> Result<CapacityReply, ServiceError> {
    if matches!(response.status().as_u16(), 404 | 405 | 501) {
        return Err(ServiceError::Config(
            "Server lacks Worker capacity protocol; upgrade Server before starting Worker",
        ));
    }
    let response = check_status(response)?;
    if response.status().as_u16() != 200 {
        return Err(ServiceError::Config(
            "unexpected capacity status; upgrade Server",
        ));
    }
    let reply = response.json::<CapacityReply>().ok().filter(|reply| {
        reply.protocol == 1 && reply.resource_decline && (1..=90).contains(&reply.ttl_secs)
    });
    reply.ok_or(ServiceError::Config(
        "invalid capacity protocol response; upgrade Server before starting Worker",
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeepaliveStep {
    Continue,
    ForceStopped,
}

pub(super) struct CapacityKeepaliveLoop {
    ka: CapacityKeepalive,
    interval: Duration,
    next_due: Instant,
}

impl CapacityKeepaliveLoop {
    pub(super) fn new(ka: CapacityKeepalive) -> Self {
        let interval = compute_capacity_keepalive_interval(ka.ttl_secs);
        let base = ka
            .tracker
            .positive_snapshot()
            .map_or_else(Instant::now, |s| s.last_sent);
        Self {
            ka,
            interval,
            next_due: base + interval,
        }
    }

    /// Best-effort capacity keepalive during active execution so long jobs (>90s)
    /// never hit `capacity_expired` even against servers without renew-side capacity
    /// touch or with high `--renew-secs`. NEVER sends positive slots while Draining
    /// or ForceStop.
    pub(super) fn maybe_refresh(
        &mut self,
        client: &Client,
        token: &str,
        shutdown: &ShutdownControl,
    ) -> KeepaliveStep {
        if shutdown.phase() != ShutdownPhase::Running || Instant::now() < self.next_due {
            return KeepaliveStep::Continue;
        }
        let snapshot = self.ka.tracker.positive_snapshot();
        match snapshot {
            None => {
                self.next_due = Instant::now() + self.interval;
            }
            Some(entry) if entry.last_sent.elapsed() < self.interval => {
                self.next_due = entry.last_sent + self.interval;
            }
            Some(entry) => {
                let req = self
                    .ka
                    .scope
                    .apply(client.post(self.ka.url.clone()))
                    .bearer_auth(token)
                    .json(&entry.body);
                match run_until_force_stop(shutdown, move || {
                    let resp = req.send().map_err(|_| ServiceError::Transport)?;
                    parse_capacity_response(resp)
                }) {
                    InterruptibleOp::ForceStopped => return KeepaliveStep::ForceStopped,
                    InterruptibleOp::Completed(Ok(reply)) => {
                        let now_inst = Instant::now();
                        if matches!(shutdown.phase(), ShutdownPhase::Draining { .. }) {
                            // Drain began while keepalive was in flight; re-assert
                            // draining (0 slots) so positive slots never stick.
                            self.ka.tracker.clear_positive();
                            let mut drain_body = entry.body.clone();
                            drain_body["available_slots"] = json!(0);
                            drain_body["reason"] = json!("draining");
                            let drain_req = self
                                .ka
                                .scope
                                .apply(client.post(self.ka.url.clone()))
                                .bearer_auth(token)
                                .json(&drain_body);
                            match run_until_force_stop(shutdown, move || {
                                let resp = drain_req.send().map_err(|_| ServiceError::Transport)?;
                                parse_capacity_response(resp)
                            }) {
                                InterruptibleOp::ForceStopped => {
                                    return KeepaliveStep::ForceStopped
                                }
                                InterruptibleOp::Completed(Ok(_)) => {
                                    shutdown.mark_draining_delivered();
                                }
                                InterruptibleOp::Completed(Err(_))
                                | InterruptibleOp::Disconnected => {}
                            }
                            self.next_due = now_inst + self.interval;
                        } else {
                            self.ka
                                .tracker
                                .refresh_timestamp_if_seq(entry.seq, now_inst);
                            let updated_iv = compute_capacity_keepalive_interval(reply.ttl_secs);
                            self.interval = updated_iv;
                            self.next_due = now_inst + updated_iv;
                        }
                    }
                    InterruptibleOp::Completed(Err(_)) | InterruptibleOp::Disconnected => {
                        eprintln!(
                            "verifier service warning: best-effort capacity keepalive failed"
                        );
                        self.next_due = Instant::now()
                            + self
                                .interval
                                .min(Duration::from_secs(CAPACITY_KEEPALIVE_RETRY_SECS));
                    }
                }
            }
        }
        KeepaliveStep::Continue
    }
}
