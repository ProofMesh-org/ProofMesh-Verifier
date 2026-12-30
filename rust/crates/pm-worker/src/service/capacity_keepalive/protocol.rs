use super::{remove_tres, CapacityTracker, CAPACITY_SEQ_HEADER};
use crate::service::retry::{decode_error, transport_error, Retry};
use crate::service::{
    capacity_payload, capacity_url, check_status, run_until_force_stop, scoped_request,
    CapacityReply, InterruptibleOp, ServiceConfig, ServiceError, ShutdownControl, ShutdownPhase,
};
use reqwest::blocking::Client;
use std::time::Instant;

#[derive(Clone)]
pub(in crate::service) struct CapacityScopeHeaders {
    runner_max_mem_bytes: Option<u64>,
    specialized: Option<(String, String, String)>,
}

impl CapacityScopeHeaders {
    pub(in crate::service) fn from_cfg(cfg: &ServiceConfig) -> Self {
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

    pub(in crate::service) fn apply(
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

// Keep the same sequence on rollback so a delayed retry cannot overtake a
// newer report or drain. Never retry a failed scalar request here.
pub(super) fn send_capacity(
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
pub(in crate::service) fn announce_capacity(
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

pub(in crate::service) fn parse_capacity_response(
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
