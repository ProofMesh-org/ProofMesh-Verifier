use super::{
    DispatchResult, PrewarmSession, PrewarmStats, SessionError, SessionFactory, SessionKey,
    SpawnSpec,
};
use crate::prewarm::protocol::{validate_ready_banner, BaselinePin, ResponseStatus, VerifyRequest};
use crate::prewarm::PrewarmConfig;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

struct ActiveSession {
    key: SessionKey,
    session: Box<dyn PrewarmSession>,
    requests_on_parent: u64,
}

struct PoolSlot {
    busy: bool,
    active: Option<ActiveSession>,
    active_pid: Option<u32>,
    shutdown_requested: bool,
}

struct SlotLease<'a> {
    runtime: &'a PoolRuntime,
    active: Option<ActiveSession>,
}

impl Drop for SlotLease<'_> {
    fn drop(&mut self) {
        let mut to_terminate = None;
        {
            let mut slot = self.runtime.slot.lock().unwrap_or_else(|e| e.into_inner());
            if slot.shutdown_requested {
                to_terminate = self.active.take();
                slot.active = None;
                slot.active_pid = None;
            } else {
                slot.active_pid = self
                    .active
                    .as_ref()
                    .map(|a| a.session.ready_banner().parent_pid);
                slot.active = self.active.take();
            }
            slot.busy = false;
            self.runtime.cvar.notify_all();
        }
        if let Some(mut stale) = to_terminate {
            stale.session.terminate();
        }
    }
}

pub(crate) struct PoolRuntime {
    config: PrewarmConfig,
    factory: Box<dyn SessionFactory>,
    slot: Mutex<PoolSlot>,
    cvar: Condvar,
    next_request_id: AtomicU64,
    requests_served: AtomicU64,
    cold_fallbacks: AtomicU64,
    parent_restarts: AtomicU64,
}

impl PoolRuntime {
    pub(crate) fn new(config: PrewarmConfig, factory: Box<dyn SessionFactory>) -> Self {
        Self {
            config,
            factory,
            slot: Mutex::new(PoolSlot {
                busy: false,
                active: None,
                active_pid: None,
                shutdown_requested: false,
            }),
            cvar: Condvar::new(),
            next_request_id: AtomicU64::new(1),
            requests_served: AtomicU64::new(0),
            cold_fallbacks: AtomicU64::new(0),
            parent_restarts: AtomicU64::new(0),
        }
    }

    pub(crate) fn config(&self) -> &PrewarmConfig {
        &self.config
    }

    pub(crate) fn record_cold_fallback(&self) {
        self.cold_fallbacks.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn stats(&self) -> PrewarmStats {
        let parent_pid = self
            .slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_pid;
        PrewarmStats {
            requests_served: self.requests_served.load(Ordering::Relaxed),
            cold_fallbacks: self.cold_fallbacks.load(Ordering::Relaxed),
            parent_restarts: self.parent_restarts.load(Ordering::Relaxed),
            parent_pid,
        }
    }

    pub(crate) fn shutdown(&self) {
        let stale = {
            let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            slot.shutdown_requested = true;
            slot.active_pid = None;
            slot.active.take()
        };
        if let Some(mut active) = stale {
            active.session.terminate();
        }
    }

    fn acquire_lease<'a>(
        &'a self,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> Result<SlotLease<'a>, DispatchResult> {
        let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        while slot.busy {
            if cancelled.load(Ordering::Acquire) {
                return Err(DispatchResult::Cancelled);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(DispatchResult::TimedOut);
            }
            let wait = Duration::from_millis(25).min(remaining);
            let (guard, _) = self
                .cvar
                .wait_timeout(slot, wait)
                .unwrap_or_else(|e| e.into_inner());
            slot = guard;
        }
        if cancelled.load(Ordering::Acquire) {
            return Err(DispatchResult::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(DispatchResult::TimedOut);
        }
        slot.busy = true;
        slot.shutdown_requested = false;
        let active = slot.active.take();
        Ok(SlotLease {
            runtime: self,
            active,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_request(
        &self,
        key: SessionKey,
        directory: &Path,
        lean_path: Option<&OsStr>,
        pin: &BaselinePin,
        mut req: VerifyRequest,
        timeout: Duration,
        cancelled: &AtomicBool,
    ) -> DispatchResult {
        if cancelled.load(Ordering::Acquire) {
            return DispatchResult::Cancelled;
        }
        let deadline = Instant::now() + timeout;
        let mut lease = match self.acquire_lease(deadline, cancelled) {
            Ok(l) => l,
            Err(early) => return early,
        };

        let needs_recycle = lease.active.as_ref().is_some_and(|a| {
            a.key != key
                || (self.config.max_requests_per_parent > 0
                    && a.requests_on_parent >= self.config.max_requests_per_parent)
        });
        if needs_recycle {
            if let Some(mut old) = lease.active.take() {
                old.session.terminate();
                self.parent_restarts.fetch_add(1, Ordering::Relaxed);
            }
        }

        if lease.active.is_none() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return DispatchResult::TimedOut;
            }
            let spawn_timeout = self.config.startup_timeout.min(remaining);
            let spec = SpawnSpec {
                supervisor_bin: &self.config.supervisor_bin,
                directory,
                lean_path,
                pin,
                startup_timeout: spawn_timeout,
            };
            let mut session = match self.factory.spawn(&spec, cancelled) {
                Ok(s) => s,
                Err(SessionError::Cancelled) => return DispatchResult::Cancelled,
                Err(SessionError::TimedOut) => {
                    if Instant::now() >= deadline {
                        return DispatchResult::TimedOut;
                    }
                    self.cold_fallbacks.fetch_add(1, Ordering::Relaxed);
                    return DispatchResult::FallbackToCold(
                        "prewarm supervisor startup timed out".into(),
                    );
                }
                Err(SessionError::Broken(msg)) => {
                    self.cold_fallbacks.fetch_add(1, Ordering::Relaxed);
                    return DispatchResult::FallbackToCold(msg);
                }
            };
            if let Err(err) = validate_ready_banner(session.ready_banner(), pin) {
                session.terminate();
                self.parent_restarts.fetch_add(1, Ordering::Relaxed);
                self.cold_fallbacks.fetch_add(1, Ordering::Relaxed);
                return DispatchResult::FallbackToCold(err);
            }
            lease.active = Some(ActiveSession {
                key,
                session,
                requests_on_parent: 0,
            });
        }

        let remaining_after_spawn = deadline.saturating_duration_since(Instant::now());
        if cancelled.load(Ordering::Acquire) {
            return DispatchResult::Cancelled;
        }
        if remaining_after_spawn.is_zero() {
            return DispatchResult::TimedOut;
        }
        req.timeout_ms = remaining_after_spawn.as_millis().min(u128::from(u64::MAX)) as u64;
        req.request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);

        let active = lease.active.as_mut().expect("active session initialized");
        let exec_res = active.session.execute(&req, deadline, cancelled);

        match exec_res {
            Ok(resp) => {
                if resp.request_id != req.request_id {
                    if let Some(mut bad) = lease.active.take() {
                        bad.session.terminate();
                    }
                    self.parent_restarts.fetch_add(1, Ordering::Relaxed);
                    self.cold_fallbacks.fetch_add(1, Ordering::Relaxed);
                    return DispatchResult::FallbackToCold(format!(
                        "prewarm response request_id {} != expected {}",
                        resp.request_id, req.request_id
                    ));
                }
                // Recycle parent on protocol-level timeout or cancellation so
                // transport and protocol termination paths share the same
                // fail-closed lifecycle contract.
                if matches!(
                    resp.status,
                    ResponseStatus::TimedOut | ResponseStatus::Cancelled
                ) {
                    if let Some(mut stale) = lease.active.take() {
                        stale.session.terminate();
                    }
                    self.parent_restarts.fetch_add(1, Ordering::Relaxed);
                    return DispatchResult::Response(resp);
                }
                let anomaly = if resp.status == ResponseStatus::InternalError {
                    Some(format!(
                        "prewarm supervisor reported internal error: {}",
                        resp.diagnostic
                    ))
                } else if !resp.child_isolated {
                    Some("prewarm response lacked child_isolated attestation".into())
                } else {
                    None
                };

                if let Some(reason) = anomaly {
                    if let Some(mut bad) = lease.active.take() {
                        bad.session.terminate();
                    }
                    self.parent_restarts.fetch_add(1, Ordering::Relaxed);
                    self.cold_fallbacks.fetch_add(1, Ordering::Relaxed);
                    return DispatchResult::FallbackToCold(reason);
                }

                active.requests_on_parent += 1;
                self.requests_served.fetch_add(1, Ordering::Relaxed);
                DispatchResult::Response(resp)
            }
            Err(SessionError::Cancelled) => {
                if let Some(mut stale) = lease.active.take() {
                    stale.session.terminate();
                }
                self.parent_restarts.fetch_add(1, Ordering::Relaxed);
                DispatchResult::Cancelled
            }
            Err(SessionError::TimedOut) => {
                if let Some(mut stale) = lease.active.take() {
                    stale.session.terminate();
                }
                self.parent_restarts.fetch_add(1, Ordering::Relaxed);
                DispatchResult::TimedOut
            }
            Err(SessionError::Broken(reason)) => {
                if let Some(mut broken) = lease.active.take() {
                    broken.session.terminate();
                }
                self.parent_restarts.fetch_add(1, Ordering::Relaxed);
                self.cold_fallbacks.fetch_add(1, Ordering::Relaxed);
                DispatchResult::FallbackToCold(reason)
            }
        }
    }
}

impl Drop for PoolRuntime {
    fn drop(&mut self) {
        self.shutdown();
    }
}
