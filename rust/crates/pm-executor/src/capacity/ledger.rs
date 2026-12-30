use super::{
    AdmissionError, Entry, LedgerInner, LedgerState, Reservation, ReservationId, ReservationLedger,
    ResourceBudget, ResourceNeed, DEFAULT_SAFETY_MARGIN_BYTES,
};
use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
    sync::{Arc, Mutex},
};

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
