//! Host and cgroup memory estimates for local scheduling. A shared cgroup's
//! OOM count is evidence about the whole group, never about an individual job.
use std::{
    collections::HashMap,
    fs,
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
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

impl ReservationLedger {
    pub fn new(budget: ResourceBudget) -> Self {
        Self::with_safety_margin(budget, DEFAULT_SAFETY_MARGIN_BYTES)
    }
    pub fn with_safety_margin(budget: ResourceBudget, safety_margin: u64) -> Self {
        Self(Arc::new(LedgerInner {
            state: Mutex::new(LedgerState {
                active: HashMap::new(),
                budget,
            }),
            next: AtomicU64::new(1),
            safety_margin,
        }))
    }
    pub fn budget(&self) -> ResourceBudget {
        self.0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .budget
    }
    /// External quota reductions freeze admissions above the new ceiling while
    /// existing reservations remain active until their process trees finish.
    pub fn update_budget(&self, budget: ResourceBudget) {
        self.0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .budget = budget;
    }
    /// Polling holds gate new polls, but are reclaimable by incoming claims.
    pub fn dispatch_capacity(&self) -> (ResourceBudget, ResourceNeed) {
        self.dispatch_capacity_with_memory(u64::MAX)
    }

    /// Bound the static balance by the last memory sample. Only unfulfilled
    /// commitments still compete with sampled free memory. The scheduler
    /// reserves the shared safety margin once, outside the reported balance.
    pub fn dispatch_capacity_with_memory(
        &self,
        mut available_bytes: u64,
    ) -> (ResourceBudget, ResourceNeed) {
        let state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        let budget = state.budget;
        let mut free = ResourceNeed {
            cpu_millis: budget.cpu_millis,
            memory_bytes: budget.memory_bytes,
        };
        for entry in state.active.values().filter(|e| !e.waiting_for_claim) {
            free.cpu_millis = free.cpu_millis.saturating_sub(entry.need.cpu_millis);
            free.memory_bytes = free.memory_bytes.saturating_sub(entry.need.memory_bytes);
            available_bytes = available_bytes.saturating_sub(entry.unfulfilled_memory_bytes);
        }
        free.memory_bytes = free.memory_bytes.min(available_bytes);
        (budget, free)
    }
    pub fn used(&self) -> (u64, u64, u16) {
        let state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .active
            .values()
            .fold((0u64, 0u64, 0u16), |(cpu, mem, slots), entry| {
                (
                    cpu.saturating_add(entry.need.cpu_millis),
                    mem.saturating_add(entry.need.memory_bytes),
                    slots.saturating_add(1),
                )
            })
    }
    pub fn available_slots(&self) -> u16 {
        self.budget().slots.saturating_sub(self.used().2)
    }
    pub fn remaining_cpu_millis(&self) -> u64 {
        self.budget().cpu_millis.saturating_sub(self.used().0)
    }
    pub fn remaining_memory_bytes(&self) -> u64 {
        self.budget().memory_bytes.saturating_sub(self.used().1)
    }
    pub fn try_reserve(
        &self,
        need: ResourceNeed,
        dynamic_available_bytes: Option<u64>,
    ) -> Result<Reservation, AdmissionError> {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::check(
            &state,
            self.0.safety_margin,
            None,
            need,
            dynamic_available_bytes,
            false,
        )?;
        let id = ReservationId(self.0.next.fetch_add(1, Ordering::Relaxed));
        state.active.insert(
            id,
            Entry {
                waiting_for_claim: false,
                need,
                unfulfilled_memory_bytes: need.memory_bytes,
            },
        );
        Ok(Reservation {
            id,
            ledger: self.clone(),
            released: false,
        })
    }
    fn check(
        state: &LedgerState,
        safety: u64,
        replacing: Option<ReservationId>,
        need: ResourceNeed,
        dynamic: Option<u64>,
        reclaim_poll_holds: bool,
    ) -> Result<(), AdmissionError> {
        let mut cpu = 0u64;
        let mut mem = 0u64;
        let mut slots = 0u16;
        let mut unfulfilled = 0u64;
        for (id, entry) in &state.active {
            if Some(*id) != replacing {
                slots = slots.saturating_add(1);
                if reclaim_poll_holds && entry.waiting_for_claim {
                    continue;
                }
                cpu = cpu.saturating_add(entry.need.cpu_millis);
                mem = mem.saturating_add(entry.need.memory_bytes);
                unfulfilled = unfulfilled.saturating_add(entry.unfulfilled_memory_bytes);
            }
        }
        if slots >= state.budget.slots {
            return Err(AdmissionError::NoSlots);
        }
        if cpu.saturating_add(need.cpu_millis) > state.budget.cpu_millis {
            return Err(AdmissionError::Cpu);
        }
        if mem.saturating_add(need.memory_bytes) > state.budget.memory_bytes {
            return Err(AdmissionError::Memory);
        }
        // A replacement inherits attributed resident usage, so only the
        // unfulfilled portion competes with other outstanding commitments.
        let resident = replacing
            .and_then(|id| state.active.get(&id))
            .map_or(0, |old| {
                old.need
                    .memory_bytes
                    .saturating_sub(old.unfulfilled_memory_bytes)
            });
        if dynamic.is_none_or(|available| {
            available
                < safety
                    .saturating_add(unfulfilled)
                    .saturating_add(need.memory_bytes.saturating_sub(resident))
        }) {
            return Err(AdmissionError::DynamicMemory);
        }
        Ok(())
    }
    fn release(&self, id: ReservationId) {
        self.0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active
            .remove(&id);
    }
}
impl Reservation {
    /// Mark a speculative hold while polling or fetching a plan. A successful
    /// adjust clears the flag atomically. A reclaimed hold still owns its slot
    /// and must adjust to the full job need before starting execution.
    pub fn set_waiting_for_claim(&mut self, waiting: bool) {
        let mut state = self
            .ledger
            .0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = state.active.get_mut(&self.id) {
            entry.waiting_for_claim = waiting;
        }
    }

    pub fn id(&self) -> ReservationId {
        self.id
    }
    pub fn adjust(
        &mut self,
        need: ResourceNeed,
        dynamic_available_bytes: Option<u64>,
    ) -> Result<(), AdmissionError> {
        let mut state = self
            .ledger
            .0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(old) = state.active.get(&self.id).copied() else {
            return Err(AdmissionError::UnknownReservation);
        };
        let check = |reclaim_poll_holds| {
            ReservationLedger::check(
                &state,
                self.ledger.0.safety_margin,
                Some(self.id),
                need,
                dynamic_available_bytes,
                reclaim_poll_holds,
            )
        };
        if check(false).is_err() {
            // Commit the displacement and replacement under the same lock.
            // Failed upgrades leave even the speculative holds untouched.
            check(true)?;
            for poll in state.active.values_mut().filter(|e| e.waiting_for_claim) {
                poll.need = ResourceNeed {
                    cpu_millis: 0,
                    memory_bytes: 0,
                };
                poll.unfulfilled_memory_bytes = 0;
            }
        }
        let fulfilled = old
            .need
            .memory_bytes
            .saturating_sub(old.unfulfilled_memory_bytes);
        let unfulfilled_memory_bytes = need.memory_bytes.saturating_sub(fulfilled);
        state.active.insert(
            self.id,
            Entry {
                waiting_for_claim: false,
                need,
                unfulfilled_memory_bytes,
            },
        );
        Ok(())
    }
    /// Call as soon as the reserved task starts consuming resources; its actual
    /// memory then appears in system/cgroup availability samples.
    pub fn fulfill_bytes(&mut self, observed_bytes: u64) -> Result<(), AdmissionError> {
        let mut state = self
            .ledger
            .0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(entry) = state.active.get_mut(&self.id) else {
            return Err(AdmissionError::UnknownReservation);
        };
        entry.unfulfilled_memory_bytes = entry.need.memory_bytes.saturating_sub(observed_bytes);
        Ok(())
    }
    pub fn release(mut self) {
        if !self.released {
            self.ledger.release(self.id);
            self.released = true;
        }
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.released {
            self.ledger.release(self.id);
            self.released = true;
        }
    }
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

fn counter(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}
fn field(data: &str, key: &str) -> Option<u64> {
    data.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        if parts.next()?.trim_end_matches(':') == key {
            parts.next()?.parse().ok()
        } else {
            None
        }
    })
}
fn min_with(value: &mut Option<u64>, limit: u64) {
    *value = Some(value.map_or(limit, |n| n.min(limit)));
}

/// Procfs may report a host path outside a subtree mount. Start at the
/// nearest visible ancestor and never use parent components to leave the mount.
pub(crate) fn visible_group(base: &Path, name: &str) -> PathBuf {
    let relative = Path::new(name.trim_start_matches('/'));
    if !relative
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return base.to_owned();
    }
    let mut group = base.join(relative);
    // Only a missing path permits fallback. Permission and I/O errors must
    // reach the sampler instead of silently dropping a tighter child quota.
    while group != base && matches!(group.try_exists(), Ok(false)) {
        if !group.pop() {
            return base.to_owned();
        }
    }
    group
}

pub fn sample_memory(proc: &Path, cgroups: &Path) -> MemorySample {
    let info = fs::read_to_string(proc.join("meminfo")).unwrap_or_default();
    let kib = |name| field(&info, name).and_then(|n| n.checked_mul(1024));
    let mut sample = MemorySample {
        available_bytes: kib("MemAvailable"),
        total_bytes: kib("MemTotal"),
        ..Default::default()
    };
    let Ok(groups) = fs::read_to_string(proc.join("self/cgroup")) else {
        sample.cgroup_read_error = true;
        return sample;
    };
    let mut membership = None;
    for row in groups.lines() {
        let Some((controllers, name)) = row
            .split_once(':')
            .and_then(|(_, rest)| rest.split_once(':'))
        else {
            continue;
        };
        if controllers.split(',').any(|s| s == "memory") {
            membership = Some((true, name));
            break;
        }
        if controllers.is_empty() {
            membership = Some((false, name));
        }
    }
    let Some((v1, name)) = membership else {
        return sample;
    };
    let (base, limit, usage, events) = if v1 {
        (
            cgroups.join("memory"),
            "memory.limit_in_bytes",
            "memory.usage_in_bytes",
            "memory.oom_control",
        )
    } else {
        (
            cgroups.to_path_buf(),
            "memory.max",
            "memory.current",
            "memory.events",
        )
    };
    let mut group = visible_group(&base, name);
    let mut found_limit = false;
    let mut read_error = false;
    sample.cgroup_oom_kill = field(
        &fs::read_to_string(group.join(events)).unwrap_or_default(),
        "oom_kill",
    );
    loop {
        if group == base && !group.join(limit).exists() {
            break;
        }
        let raw_limit = fs::read_to_string(group.join(limit));
        if let Ok(raw) = &raw_limit {
            if raw.trim() == "max" || raw.trim().parse::<u64>().is_ok_and(|n| n >= 1 << 60) {
                // Explicitly unlimited at this ancestor.
            } else if let Some(max) = raw.trim().parse::<u64>().ok().filter(|n| *n > 0) {
                found_limit = true;
                sample.total_bytes = sample.total_bytes.map(|total| total.min(max));
                match counter(&group.join(usage)) {
                    Some(used) => {
                        let reclaimable = if v1 {
                            0
                        } else {
                            field(
                                &fs::read_to_string(group.join("memory.stat")).unwrap_or_default(),
                                "inactive_file",
                            )
                            .unwrap_or(0)
                        };
                        let free = max.saturating_sub(used.saturating_sub(reclaimable));
                        min_with(&mut sample.cgroup_remaining_bytes, free);
                        sample.available_bytes = sample.available_bytes.map(|n| n.min(free));
                    }
                    None => read_error = true,
                }
            } else {
                read_error = true;
            }
        } else {
            read_error = true;
        }
        if found_limit && sample.cgroup_remaining_bytes.is_none() {
            read_error = true;
        }
        if group == base || !group.pop() {
            break;
        }
    }
    sample.cgroup_limited = Some(found_limit);
    sample.cgroup_read_error = read_error;
    sample
}

#[derive(Debug, Default)]
pub struct MemoryPressure {
    last: Option<Instant>,
    sample: MemorySample,
    paused: bool,
    recovered: u8,
}
impl MemoryPressure {
    pub fn paused(&self) -> bool {
        self.paused
    }
    /// A failed sample or pending pressure recovery cannot admit new work.
    pub fn available_bytes(&self) -> u64 {
        if self.paused {
            0
        } else {
            self.sample.available_bytes.unwrap_or(0)
        }
    }
    pub fn recovery_samples(&self) -> u8 {
        self.recovered
    }
    /// Inject a monotonic timestamp and a sampler to share the same state across slots.
    pub fn update(&mut self, now: Instant, read: impl FnOnce() -> MemorySample) -> MemorySample {
        let spaced = self
            .last
            .is_none_or(|last| now.saturating_duration_since(last) >= Duration::from_secs(1));
        self.sample = read();
        let available = self.sample.available_bytes;
        if available.is_none()
            || self.sample.cgroup_read_error
            || available.is_some_and(|n| n < 3 * GIB || (self.paused && n < 7 * GIB / 2))
        {
            self.paused = true;
            self.recovered = 0;
            self.last = Some(now);
        }
        if self.paused && spaced {
            self.last = Some(now);
            self.recovered =
                if available.is_some_and(|n| n >= 7 * GIB / 2) && !self.sample.cgroup_read_error {
                    self.recovered.saturating_add(1)
                } else {
                    0
                };
            if self.recovered >= 3 {
                self.paused = false;
                self.recovered = 0;
            }
        }
        self.sample
    }
}
