//! Host and cgroup memory estimates for local scheduling. A shared cgroup's
//! OOM count is evidence about the whole group, never about an individual job.

mod ledger;
mod memory;

pub use memory::sample_memory;
pub(crate) use memory::visible_group;

use std::{
    collections::HashMap,
    sync::atomic::AtomicU64,
    sync::{Arc, Mutex},
    time::Instant,
};

const GIB: u64 = 1 << 30;
pub const DEFAULT_SAFETY_MARGIN_BYTES: u64 = GIB;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceBudget {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub slots: u16,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceNeed {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReservationId(u64);
impl ReservationId {
    pub fn get(self) -> u64 {
        self.0
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionError {
    NoSlots,
    Cpu,
    Memory,
    DynamicMemory,
    UnknownReservation,
}

#[derive(Clone, Copy)]
struct Entry {
    waiting_for_claim: bool,
    need: ResourceNeed,
    unfulfilled_memory_bytes: u64,
}
struct LedgerState {
    active: HashMap<ReservationId, Entry>,
    budget: ResourceBudget,
}
struct LedgerInner {
    state: Mutex<LedgerState>,
    next: AtomicU64,
    safety_margin: u64,
}
/// Process-local atomic ledger. A reservation is owned by one execution attempt
/// and returned exactly once when dropped after its process tree has completed.
#[derive(Clone)]
pub struct ReservationLedger(Arc<LedgerInner>);
pub struct Reservation {
    id: ReservationId,
    ledger: ReservationLedger,
    released: bool,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MemorySample {
    pub available_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub cgroup_remaining_bytes: Option<u64>,
    pub cgroup_oom_kill: Option<u64>,
    /// `Some(false)` means no enforceable memory limit was found; `None` with
    /// `cgroup_read_error` means a detected limit could not be sampled.
    pub cgroup_limited: Option<bool>,
    pub cgroup_read_error: bool,
}

#[derive(Debug, Default)]
pub struct MemoryPressure {
    last: Option<Instant>,
    sample: MemorySample,
    paused: bool,
    recovered: u8,
}
