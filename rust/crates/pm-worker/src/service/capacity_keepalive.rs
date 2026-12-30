//! Capacity announcement tracking and best-effort mid-job keepalive scheduling.

mod protocol;
mod refresh;
mod tracker;

pub(super) use protocol::{announce_capacity, parse_capacity_response, CapacityScopeHeaders};
pub(super) use refresh::{CapacityKeepalive, CapacityKeepaliveLoop, KeepaliveStep};
pub(super) use tracker::CapacityTracker;

use super::{ExitSignal, RenewControl, ShutdownPhase, FORCE_STOP_JOIN_GRACE, SHUTDOWN_POLL_STEP};
use reqwest::blocking::Client;
use std::{
    sync::{atomic::Ordering, mpsc},
    thread,
    time::{Duration, Instant},
};

pub(super) const CAPACITY_SEQ_HEADER: &str = "x-pm-capacity-seq";
const CAPACITY_KEEPALIVE_MAX_SECS: u64 = 30;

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
