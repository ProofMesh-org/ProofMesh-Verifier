use super::{remove_tres, AnnouncedCapacity, CapacityAnnouncement};
use sha2::{Digest, Sha256};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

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
pub(in crate::service) struct CapacityTracker(Arc<Mutex<CapacityTrackerState>>);

impl CapacityTracker {
    /// Reserves the next strictly increasing sequence number for an explicit
    /// capacity announcement (`announce_capacity`, pause, downgrade, or draining).
    /// Immediately clears any cached positive snapshot on zero-slot, downgrade, or
    /// payload changes so no keepalive thread can launch a request with superseded state.
    pub(in crate::service) fn begin_announcement(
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
    pub(super) fn begin_upgrade(
        &self,
        seq: u64,
        body: &serde_json::Value,
    ) -> Option<CapacityAnnouncement> {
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

    pub(in crate::service) fn record_announced(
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

    pub(in crate::service) fn reset_negotiation(&self) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.tres_config = None;
        if let Some(last) = &mut state.last {
            remove_tres(&mut last.body);
        }
    }

    pub(super) fn negotiate(&self, seq: u64, body: &serde_json::Value, supported: bool) {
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

    pub(in crate::service) fn clear_positive(&self) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.next_seq = guard
            .next_seq
            .checked_add(1)
            .expect("capacity seq overflow");
        guard.last = None;
    }

    pub(super) fn refresh_timestamp_if_seq(&self, seq: u64, sent_at: Instant) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = guard.last.as_mut() {
            if last.seq == seq {
                last.last_sent = sent_at;
            }
        }
    }

    pub(in crate::service) fn positive_snapshot(&self) -> Option<AnnouncedCapacity> {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .last
            .as_ref()
            .filter(|entry| entry.available_slots > 0)
            .cloned()
    }
}
