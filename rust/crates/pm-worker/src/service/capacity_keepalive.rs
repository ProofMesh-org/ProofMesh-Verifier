//! Capacity announcement tracking and best-effort mid-job keepalive scheduling.

use super::retry::{decode_error, transport_error, Retry};
use super::{
    capacity_payload, capacity_url, check_status, run_until_force_stop, scoped_request,
    CapacityReply, ExitSignal, InterruptibleOp, RenewControl, ServiceConfig, ServiceError,
    ShutdownControl, ShutdownPhase, FORCE_STOP_JOIN_GRACE, SHUTDOWN_POLL_STEP,
};
use reqwest::blocking::Client;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(super) const CAPACITY_SEQ_HEADER: &str = "x-pm-capacity-seq";
const CAPACITY_KEEPALIVE_MAX_SECS: u64 = 30;
const CAPACITY_KEEPALIVE_RETRY_SECS: u64 = 5;

static BOOT_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

fn generate_boot_id() -> String {
    let counter = BOOT_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let pid = std::process::id();
    let mut entropy = [0u8; 8];
    let _ = getrandom::getrandom(&mut entropy);
    let mut hasher = Sha256::new();
    hasher.update(pid.to_be_bytes());
    hasher.update(nanos.to_be_bytes());
    hasher.update(counter.to_be_bytes());
    hasher.update(entropy);
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

#[derive(Clone)]
pub(super) struct CapacityAnnouncement {
    pub(super) seq: u64,
    pub(super) header_value: String,
}

#[derive(Clone)]
pub(super) struct AnnouncedCapacity {
    pub(super) seq: u64,
    pub(super) header_value: String,
    pub(super) body: serde_json::Value,
    pub(super) available_slots: u8,
    pub(super) last_sent: Instant,
}

struct CapacityTrackerState {
    boot_id: String,
    next_seq: u64,
    tres_config: Option<String>,
    last: Option<AnnouncedCapacity>,
}

impl Default for CapacityTrackerState {
    fn default() -> Self {
        Self {
            boot_id: generate_boot_id(),
            next_seq: 0,
            tres_config: None,
            last: None,
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct CapacityTracker(Arc<Mutex<CapacityTrackerState>>);

impl CapacityTracker {
    /// Reserves the next strictly increasing sequence number for an explicit
    /// capacity announcement (`announce_capacity`, pause, downgrade, or draining).
    /// Immediately clears any cached positive snapshot on zero-slot, downgrade, or
    /// payload changes so no keepalive thread can launch a request with superseded state.
    pub(super) fn begin_announcement(
        &self,
        available_slots: u8,
        mut body: Option<&mut serde_json::Value>,
    ) -> CapacityAnnouncement {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // Negotiate under the same lock that orders reports across slots.
        if let Some(report) = body.as_deref_mut() {
            if guard.tres_config.as_deref() != report["config_id"].as_str() {
                guard.tres_config = None;
                remove_tres(report);
            }
        }
        if available_slots == 0
            || guard.last.as_ref().is_some_and(|last| {
                available_slots < last.available_slots
                    || body.as_deref().is_some_and(|next| next != &last.body)
            })
        {
            guard.last = None;
        }
        Self::next(&mut guard)
    }

    // Never let a delayed scalar reply overwrite a newer sample or drain.
    fn begin_upgrade(&self, seq: u64, body: &serde_json::Value) -> Option<CapacityAnnouncement> {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if guard.next_seq != seq
            || body.get("tres").is_none()
            || guard.tres_config.as_deref() != body["config_id"].as_str()
        {
            return None;
        }
        guard.last = None;
        Some(Self::next(&mut guard))
    }

    fn next(guard: &mut CapacityTrackerState) -> CapacityAnnouncement {
        let seq = guard
            .next_seq
            .checked_add(1)
            .expect("capacity seq overflow");
        guard.next_seq = seq;
        let header_value = format!("{}:{seq}", guard.boot_id);
        CapacityAnnouncement { seq, header_value }
    }

    pub(super) fn record_announced(
        &self,
        announcement: &CapacityAnnouncement,
        body: serde_json::Value,
        available_slots: u8,
        sent_at: Instant,
    ) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if announcement.seq != guard.next_seq {
            // A newer announcement (pause, downgrade, draining, or another slot)
            // already superseded this seq while it was in flight.
            return;
        }
        if available_slots == 0 {
            guard.last = None;
        } else {
            guard.last = Some(AnnouncedCapacity {
                seq: announcement.seq,
                header_value: announcement.header_value.clone(),
                body,
                available_slots,
                last_sent: sent_at,
            });
        }
    }

    pub(super) fn reset_negotiation(&self) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.tres_config = None;
        if let Some(last) = &mut state.last {
            remove_tres(&mut last.body);
        }
    }

    fn negotiate(&self, seq: u64, body: &serde_json::Value, supported: bool) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if state.next_seq != seq {
            return;
        }
        state.tres_config = if supported {
            body["config_id"].as_str().map(str::to_owned)
        } else {
            if let Some(last) = &mut state.last {
                remove_tres(&mut last.body);
            }
            None
        };
    }

    pub(super) fn clear_positive(&self) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.next_seq = guard
            .next_seq
            .checked_add(1)
            .expect("capacity seq overflow");
        guard.last = None;
    }

    fn refresh_timestamp_if_seq(&self, seq: u64, sent_at: Instant) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = guard.last.as_mut() {
            if last.seq == seq {
                last.last_sent = sent_at;
            }
        }
    }

    pub(super) fn positive_snapshot(&self) -> Option<AnnouncedCapacity> {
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
    runner_max_mem_bytes: Option<u64>,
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
        Self {
            specialized,
            runner_max_mem_bytes: (cfg.local_runner.is_some() || cfg.runner_allowlist.is_some())
                .then_some(cfg.runner_max_mem_bytes),
        }
    }

    pub(super) fn apply(
        &self,
        mut req: reqwest::blocking::RequestBuilder,
    ) -> reqwest::blocking::RequestBuilder {
        req = req.header("x-pm-worker-version", env!("CARGO_PKG_VERSION"));
        // A header keeps the strict v1 JSON body compatible with older servers.
        if let Some(limit) = self.runner_max_mem_bytes {
            req = req.header("x-pm-runner-max-mem-bytes", limit);
        }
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

fn remove_tres(body: &mut serde_json::Value) {
    if let Some(fields) = body.as_object_mut() {
        fields.remove("tres");
    }
}

// Keep the same sequence on rollback so a delayed retry cannot overtake a
// newer report or drain. Never retry a failed scalar request here.
fn send_capacity(
    request: reqwest::blocking::RequestBuilder,
    mut body: serde_json::Value,
    tracker: CapacityTracker,
    seq: u64,
) -> Result<(CapacityReply, serde_json::Value), ServiceError> {
    let result = (|| {
        let mut response = request
            .try_clone()
            .ok_or(ServiceError::Transport)?
            .json(&body)
            .send()
            .map_err(transport_error)?;
        if response.status().as_u16() == 422 && body.get("tres").is_some() {
            tracker.negotiate(seq, &body, false);
            remove_tres(&mut body);
            response = request.json(&body).send().map_err(transport_error)?;
        }
        parse_capacity_response(response)
    })();
    let supported = result.as_ref().is_ok_and(|reply| reply.tres_supported);
    tracker.negotiate(seq, &body, supported);
    if !supported {
        remove_tres(&mut body);
    }
    result.map(|reply| (reply, body))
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
    retry: &Retry,
) -> Result<Option<CapacityReply>, ServiceError> {
    let mut body = capacity_payload(cfg, available_slots, reason);
    let clamped_slots = body["available_slots"].as_u64().unwrap_or(0) as u8;
    let had_vector = body.get("tres").is_some();
    let mut announcement = cfg
        .capacity_tracker
        .begin_announcement(clamped_slots, Some(&mut body));
    // A rollback retry inside send_capacity is already a negotiated attempt.
    // Only upgrade a report that was scalar before its first send.
    let mut handshake = had_vector && body.get("tres").is_none();
    loop {
        let req = scoped_request(client.post(capacity_url(cfg)?), cfg)
            .header(CAPACITY_SEQ_HEADER, &announcement.header_value)
            .bearer_auth(&cfg.token);
        let req = retry.request(req)?;
        let tracker = cfg.capacity_tracker.clone();
        let (reply, sent) = match run_until_force_stop(shutdown, move || {
            send_capacity(req, body, tracker, announcement.seq)
        }) {
            InterruptibleOp::Completed(result) => result?,
            InterruptibleOp::ForceStopped => return Ok(None),
            InterruptibleOp::Disconnected => return Err(ServiceError::Transport),
        };
        if handshake && reply.tres_supported && shutdown.phase() == ShutdownPhase::Running {
            body = capacity_payload(cfg, available_slots, reason);
            let Some(upgrade) = cfg.capacity_tracker.begin_upgrade(announcement.seq, &body) else {
                return Ok(None);
            };
            announcement = upgrade;
            handshake = false;
            continue;
        }
        cfg.capacity_tracker
            .record_announced(&announcement, sent, clamped_slots, Instant::now());
        return Ok(Some(reply));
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
    let invalid = ServiceError::Config(
        "invalid capacity protocol response; upgrade Server before starting Worker",
    );
    let reply = response
        .json::<CapacityReply>()
        .map_err(|err| decode_error(err, invalid.clone()))?;
    if reply.protocol == 1 && reply.resource_decline && (1..=90).contains(&reply.ttl_secs) {
        Ok(reply)
    } else {
        Err(invalid)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeepaliveStep {
    Continue,
    ForceStopped,
}

pub(super) struct CapacityKeepaliveLoop {
    ka: CapacityKeepalive,
    interval: Duration,
    next_due: Option<Instant>,
    retry: Retry,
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
            next_due: Some(base + interval),
            retry: Retry::default(),
        }
    }

    /// Best-effort capacity keepalive during active execution so long jobs (>90s)
    /// never hit `capacity_expired` even against servers without renew-side capacity
    /// touch or with high `--renew-secs`. NEVER sends positive slots while Draining
    /// or ForceStop, and reuses the snapshot's original `x-pm-capacity-seq` so a
    /// delayed keepalive can never overwrite a newer zero-slot/downgraded report.
    pub(super) fn maybe_refresh(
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

pub(super) struct CapacityKeepaliveHandle {
    handle: thread::JoinHandle<()>,
    exited: mpsc::Receiver<()>,
}

/// Runs optional capacity keepalive in its own lightweight background thread so
/// a stalled or slow `/v1/capacity` request can never delay `/v1/renew`.
pub(super) fn spawn_capacity_keepalive(
    client: Client,
    token: String,
    ka: CapacityKeepalive,
    control: &RenewControl,
) -> CapacityKeepaliveHandle {
    let done = control.done.clone();
    let completing = control.completing.clone();
    let shutdown = control.shutdown.clone();
    let (exit_tx, exit_rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let _exit_signal = ExitSignal(exit_tx);
        let mut keepalive = CapacityKeepaliveLoop::new(ka);
        while !done.load(Ordering::Acquire) {
            if shutdown.phase() != ShutdownPhase::Running {
                break;
            }
            if !completing.load(Ordering::Acquire)
                && keepalive.maybe_refresh(&client, &token, &shutdown)
                    == KeepaliveStep::ForceStopped
            {
                break;
            }
            thread::sleep(SHUTDOWN_POLL_STEP);
        }
    });
    CapacityKeepaliveHandle {
        handle,
        exited: exit_rx,
    }
}

pub(super) fn stop_capacity_keepalive(
    control: &RenewControl,
    keepalive: &mut Option<CapacityKeepaliveHandle>,
) {
    control.done.store(true, Ordering::Release);
    let Some(CapacityKeepaliveHandle { handle, exited }) = keepalive.take() else {
        return;
    };
    match exited.try_recv() {
        Ok(()) | Err(mpsc::TryRecvError::Disconnected) => {
            let _ = handle.join();
            return;
        }
        Err(mpsc::TryRecvError::Empty) => {}
    }
    match exited.recv_timeout(FORCE_STOP_JOIN_GRACE) {
        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = handle.join();
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            eprintln!(
                "verifier service warning: capacity keepalive HTTP request still in flight at job end; detaching for bounded teardown"
            );
        }
    }
}
